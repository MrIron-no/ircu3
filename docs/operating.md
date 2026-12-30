# Operating ircu3

How to configure, run, upgrade and try out an ircu3 server. To install one for the first time, start with
[INSTALL.md](../INSTALL.md). For a short introduction see the [README](../README.md); for how the code is organised see [CODEMAP.md](CODEMAP.md).

## Contents

- [Limitations](#limitations)
- [Linux requirements](#linux-requirements-running-ircd)
- [Build and test](#build-and-test)
- [Configuring a server (`node.toml`)](#configuring-a-server-nodetoml)
  - [Naming servers](#naming-servers) · [Mesh links and dial addresses](#mesh-links-and-dial-addresses) · [Pinning a member's certificate or key](#pinning-a-members-certificate-or-key) · [Member addresses](#member-addresses) · [Startup checks](#startup-checks) · [Accounts](#accounts) · [Connection limits](#connection-limits) · [Client listeners: WebSocket and proxies](#client-listeners-websocket-and-proxies-port) · [DNS, ident and WebIRC](#dns-ident-and-webirc) · [Operators](#operators) ·
    [Server notices of mesh links](#server-notices-of-mesh-links) · [Admin API](#admin-api) · [Metrics (Prometheus)](#metrics-prometheus) · [Files](#files) · [Client certificate](#client-certificate)
- [P10 gateway (`ircu3-gateway`)](#p10-gateway-ircu3-gateway): see [gateway.md](gateway.md)
- [Network config and membership changes (`network.toml`)](#network-config-and-membership-changes-networktoml)
  - [Editing the running config: pull, edit, push](#editing-the-running-config-pull-edit-push) · [Registration checks](#registration-checks) · [S-lines (the spam filter)](#s-lines-the-spam-filter) · [Service members](#service-members) · [Verifying a chain; cservice-api's member pins](#verifying-a-chain-cservice-apis-member-pins) · [Joining a new server](#joining-a-new-server)
- [Network admin UI (`ircu3-admin`)](#network-admin-ui-ircu3-admin)
  - [Install](#install) · [`admin.toml`](#admintoml) · [Users](#users) · [Security model](#security-model) · [The mesh map](#the-mesh-map) · [Editing the network config](#editing-the-network-config) · [History](#history)
- [Hot reload](#hot-reload)
  - [Rules versions](#rules-versions)
- [Upgrading](#upgrading)
  - [Rolling upgrades and the mesh protocol](#rolling-upgrades-and-the-mesh-protocol) · [Order of an upgrade](#order-of-an-upgrade) · [Restarting the whole network](#restarting-the-whole-network)
- [Try it with an IRC client](#try-it-with-an-irc-client)
  - [Admin UI of the test network](#admin-ui-of-the-test-network) · [Watching server-to-server traffic](#watching-server-to-server-traffic)
- [IRC commands](#irc-commands)
  - [STATS](#stats) · [Differences from IRCu](#differences-from-ircu)
- [Netsplits](#netsplits)
  - [Lagging servers](#lagging-servers)
- [Hydra demo](#hydra-demo)

## Limitations

ircu3 is not ready to run on the open internet.

- Client flood protection is IRCu's: connection classes (`[[class]]`: SendQ, receive-queue limit,
  ping frequency, link limit), receive-queue limits, the per-command input lag (operators included),
  target-change and nick-change throttling (`439`, `438`) and IPcheck reconnect throttling, with
  IRCu's defaults (`[flood]` and `[ipcheck]` in `node.toml`). One deviation, on by default: a client
  over its receive-queue limit is throttled (its socket is not read until the queue drains) rather
  than closed `Excess Flood` at once; `[flood] overflow = "kill"` restores IRCu (see
  [Flood control](ircu-differences.md#flood-control)). Also not IRCu's: a line that makes several state changes (`JOIN #a,#b,…`, `JOIN 0`)
  adds half a second of input lag for each after the first. The limit of 3 failed SASL attempts per connection is not IRCu's. The rest of the server is not hardened: do not expose it to untrusted networks.
- The event history in memory is bounded by checkpoints, not by size. The log and its archive keep every event
  since the last final checkpoint, which the branch leader takes once the branch is 10 minutes old or holds 50,000
  events, and only while every server of its side is visible and no heal is under way: during a split, a heal or
  an unreachable member the history grows with the network's event rate. A server keeps no other copy of the
  events it created (only test-control builds do, for `/audit`). The hot-reload blob carries the same history.
- A server whose links lag past the reachability timeout (one-way latency around 2 s at the default), lose heavily or
  stop delivering is partitioned off within seconds, silently for the clients, and split off for them (QUITs) only
  after twice `ping_freq_secs` (180 s) without it, as IRCu would ping it out; one whose link keeps failing is held down
  for up to 10 minutes (flap damping), so it may stay away that long after its network recovers. Below the timeout it
  stays in, and finality (W, checkpoints, services that follow final events) trails by its round trip. See
  [Lagging servers](#lagging-servers).
- Durability means a confirmed event survives a single server crash, not simultaneous loss of several servers.
- Linux only (hot reload needs kTLS and Linux ≥ 6.14, see [Linux requirements](#linux-requirements-running-ircd); macOS builds run without it).
  OS-specific code is isolated in `crates/platform`.
- Secret channels are stricter than in IRCu: non-members cannot see them in any query.

Requirements, building and installing a server: see [INSTALL.md](../INSTALL.md).

## Linux requirements (running `ircd`)

Hot reload (`[upgrade] enabled`, the default on Linux) hands every TLS connection, clients and mesh links, to
the kernel (kTLS) at the end of its handshake, so a new binary can take the connections over without dropping
them (`docs/design/hot-reload.md`). `ircd` then refuses to start unless:

- the kernel `tls` module is loaded (`sudo modprobe tls`, or list `tls` in `/etc/modules-load.d/`): otherwise
  "modprobe tls or set upgrade.enabled=false";
- the kernel is Linux 6.14 or newer, which lets `ircd` follow a peer's TLS 1.3 KeyUpdate by installing new
  keys: otherwise "hot reload needs Linux ≥ 6.14 (kTLS rekey) or set upgrade.enabled=false".

For development and test machines on older kernels (Docker Desktop/colima VMs and GitHub runners run 6.8 to
6.11) set `allow_old_kernel = true` under `[upgrade]`: `ircd` logs a loud warning and closes a connection whose
peer sends a KeyUpdate (rare: rustls rekeys on its own only near a cipher's record limit, and mesh links pin
ChaCha20-Poly1305, which has none) instead of rekeying it. The test harness renders this into every Docker
node. `upgrade.enabled = false` keeps TLS in userspace (rustls) and works anywhere, without hot reload; it is
the default on macOS.

## Build and test

The Docker suites need Docker on a Linux kernel 6.1 or newer with the `sch_netem`, `iptable_filter`, `nf_tables` and `tls`
modules (`just preflight` checks this). `just test-linux` runs the Linux-only kTLS, descriptor passing and pidfd tests in
a container: Docker with the `tls` module loaded on its host (colima: `colima ssh -- sudo modprobe tls`). Also
needed: [`just`](https://github.com/casey/just) and [`cargo-nextest`](https://nexte.st).

```sh
just fmt              # cargo fmt --all
just lint             # clippy, warnings are errors
just test             # unit, property, simulator and scenario suites (default seed counts)
just test-full        # the same, then the simulator and scenario suites in release with SIM_SEEDS=1000 (CI)
just test-control     # host and ircd suites with the test-control admin endpoints
just test-linux       # the workspace and test-control suites on Linux in a container (kTLS)
just sim-nightly      # SIM_SEEDS=10000 with a time-based seed base
just ci               # lint + test-full + test-control
just docker-build     # build the ircu3:test image (ircd and ircu3-gateway)
just preflight        # check the host can run the Docker suites (prints PREFLIGHT OK)
just docker-test-quick   # scenarios on real containers, 3 hubs + 2 leaves
just docker-test-full    # scenarios on the full topology (5 hubs, 10 leaves)
just mutation-check   # prove the harness catches a deliberately broken core
just spike            # kTLS handover spike (spikes/ktls-handover)
```

See [docs/testing.md](testing.md) for seeds, environment variables and writing scenarios.

## Configuring a server (`node.toml`)

**Complete, commented example configs** are in [`examples/`](../examples/README.md): a hub's
[`node-hub.toml`](../examples/node-hub.toml) shows every key with its default, range and IRCu counterpart, and
[`node-leaf.toml`](../examples/node-leaf.toml), [`gateway.toml`](../examples/gateway.toml),
[`service.toml`](../examples/service.toml) and [`network.toml`](../examples/network.toml) the other files of the
same example network. Tests load each of them, so they stay in step with the code.

The core of a hub's `node.toml`, next to the shared `network.toml`:

```toml
server_name = "hub1.example.net"
server_id = 1
network_config = "/etc/ircu3/network.toml"
network_admin_key = "<admin public key: 64 hex digits>"
mesh_listen = "0.0.0.0:7000"
admin_listen = "127.0.0.1:8080"        # omit to disable the admin API
cert = "/etc/ircu3/certs/hub1.example.net.crt"   # mesh certificate, pinned in network.toml
key = "/etc/ircu3/certs/hub1.example.net.key"    # mode 0600 or stricter, else ircd refuses to start
client_listen = "0.0.0.0:6697"
client_cert = "/etc/ircu3/certs/irc.example.net.crt"
client_key = "/etc/ircu3/certs/irc.example.net.key"

# The servers this one dials (IRCu Connect blocks with autoconnect); REHASH reloads them.
[[peer]]
name = "hub2.example.net"
address = "hub2.example.net:7000"
```

Everything else (mesh timing, `[flood]`, `[[class]]`, `[ipcheck]`, `[lookup]`, `[[webirc]]`, `[[oper]]`,
`[[client]]`, `[his]`, `[admin]`, `[caps]`, `[sts]`, `[resume]`, `[upgrade]`, `[policy]`, `[sasl]`,
`[registration]`, `[[port]]`) is optional and documented in [`examples/node-hub.toml`](../examples/node-hub.toml);
the sections below explain the topics that need more than a comment.

The P10 border's links (`p10_listen`, `[[p10_link]]`) are not the ircd's: they run on the gateway member's
`ircu3-gateway`, see [gateway.md](gateway.md).

### Naming servers

Name each server by its **full DNS name** as its `[[member]] name` in `network.toml`, e.g.
`Oslo.NO.EU.UnderNet.org`: the same name is the server's DNS name, the DNS name (SAN) in its mesh certificate, and the
server name every client sees on every server (`001`-`005`, reply prefixes, WHOIS `312`, WHO, LINKS, MAP, notices,
`TIME <server>` and the other remote queries). Use that name everywhere a member is named: `server_name` in its own
`node.toml`, `[[peer]] name` and `[[seed]] name` on other servers, `[[link]] a`/`b`, `p10.gateway`, `[[oper]] scope`.

- **The certificate's SAN must match the member name** (DNS names compare without case, so a lowercase SAN matches
  `Oslo.NO.EU.UnderNet.org`). A server whose certificate pin matches but whose SAN names something else is refused.
- **A short name** (no dot, e.g. `hub1` as in the test networks) still works: clients see it as `<member>.<network>`
  (`hub1.testnet`), the same on every server.
- **Rules**: a member name is a DNS host name, 1 to 63 bytes (IRCu's `HOSTLEN`) of dot-separated labels of letters,
  digits and `-` (no label empty or starting or ending with `-`, the last label not all digits); a short name's
  `<member>.<network>` must fit 63 bytes too; no IP literals; no two members with the same client-visible name in any
  case (`hub1` and `hub1.testnet` would be one server to clients). `ircd network sign` and a node loading
  `network.toml` refuse anything else, naming the member.
- **`client_server_name`** in `node.toml` no longer sets a separate name: a value that differs from the member's
  client-visible name is refused at start-up (the same name, in any case, is accepted). Remove it, or rename the
  member (with a certificate for the new name).
- Renaming a member is a membership change: a new certificate with the new SAN (its `key_sha256` stays if the key
  does; a `cert_sha256` is new), and a signed config naming it; a node keeps its name for its process lifetime (a hot reload refuses a different `server_name`).

### Mesh links and dial addresses

`network.toml` lists the members (name, id, role, certificate or key
pins, votes) and the links between them; it is the same file on every server and what the
network admin signs. A signed config is bound to its network by `[network] name`: a config naming another
network than the running one is refused (so a config signed for one network cannot be replayed on another under the
same admin key), which also means a network cannot be renamed by a new signed config:

```toml
[network]
name = "testnet"
casemapping = "rfc1459"

[[member]]
name = "hub1"
id = 1
role = "hub"
key_sha256 = "<64 hex digits>"         # the public key's SHA-256 (survives a renewal with the same key)
# address = "hub1.example.net:7000"    # optional, see below

[[member]]
name = "leaf1"
id = 101
role = "leaf"
cert_sha256 = "<64 hex digits>"        # the certificate's SHA-256, as ircu2's tls fingerprint
client_address = "irc1.example.net:6697"  # optional: public client (TLS) address, see below

[[link]]
a = "hub1"
b = "leaf1"
```

The `[[link]]` list is the allowed-link policy: a server accepts a mesh connection only from a member
whose certificate matches its pin *and* that is its link neighbour, and MAP, LINKS, `STATS c` and the
admin UI draw the configured links from it. Which end dials, and where, is each server's own
business: a server dials exactly its `[[peer]]` entries in `node.toml` that are link neighbours in
the current network config. A `[[peer]]` that is not (yet) a member or not linked is logged and
skipped until a signed config lists it, so a hub can name a new leaf before the config that adds it
arrives. Addresses are `host:port`, resolved at every dial (a DNS name may move).

### Pinning a member's certificate or key

Members trust each other only through the pins of the signed config; there is no CA. A member has pins of one kind or
both, each one string or a list of up to 4, and at least one in all:

- **`key_sha256`** (recommended): the SHA-256 of the certificate's public key (SubjectPublicKeyInfo, DER). A renewed
  certificate that keeps the key keeps the pin, so certificates can be renewed, automatically too, with no new
  config.
- **`cert_sha256`**: the SHA-256 of the certificate (DER), as ircu2's `Connect { tls fingerprint }`. Every renewal
  changes it. Configs written before key pins existed use it, and they keep their meaning.

A certificate is accepted when it matches any pin of either kind of a member *and* its SAN names that member.
`ircd pin <cert.pem>` prints both values for a certificate:

```sh
ircd pin /etc/ircu3/certs/hub1.example.net.crt
# cert_sha256 5f0c…
# key_sha256 9d82…
```

Without `ircd`: `openssl x509 -in cert.pem -outform der | sha256sum` gives `cert_sha256`, and
`openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum` gives `key_sha256`.

#### Rotating a member's certificate or key

A pin change is a membership change: two signed configs, with the member linked throughout.

- **Renewing with the same key, pinned by `key_sha256`**: nothing to sign. Install the renewed certificate and restart
  or hot-reload the server.
- **A new key, pinned by `key_sha256`**: on the server, make the new key and certificate (do not install it yet) and
  take its `key_sha256`. Sign a config whose member lists both pins, `key_sha256 = ["<old>", "<new>"]`, and wait until
  every server runs it. Install the new certificate. Once every link is back, sign a config with only the new pin.
- **A new certificate, pinned by `cert_sha256`**: the same steps with `cert_sha256 = ["<old>", "<new>"]`; this is
  every renewal, as with ircu2's fingerprints.
- **From `cert_sha256` to `key_sha256`**: add the `key_sha256` of the current certificate next to the `cert_sha256`,
  sign, then drop the `cert_sha256` in a later config. The certificate matches either pin throughout.

The servers pin a signed config's members as they adopt it; links already up are not re-checked. A pin dropped from
the config refuses the old certificate or key at the next handshake.

### Member addresses

A member's `address` can live in two places, and the choice is a privacy trade-off:

- **In `node.toml` only** (the default, and what the test networks render): the signed config has no
  addresses, and the dialling server's `[[peer]] address` names its peer. A leaf that only accepts
  learns no hub's address at all; a hub knows only the addresses of the peers it dials.
- **In the signed config**: `address` on a `[[member]]`. Every server of the network sees it (it is
  in every node's `/state` and in the config chain), but `[[peer]]` then needs only the name. When
  both are set the signed address wins and a differing `[[peer]] address` is logged as a warning.

A `[[peer]]` whose member has no address in either place is refused when `node.toml` is loaded (and
by REHASH, which then keeps the running peers). If both ends list each other, the two dials can
cross: each server keeps the link the lower `server_id` dialled and closes the other ("duplicate
link"); a dial loop also skips its peer while a link to it is up, as IRCu's autoconnect does. An
operator's `REHASH` reloads `[[peer]]`: new peers are dialled at once, a removed peer is no longer
redialled, and a link that is up stays until it drops (`SQUIT` it to drop it now). `CONNECT` asks
for an immediate dial, which only the end that lists the peer makes.

**Who may start a handshake on `mesh_listen`.** Before a TLS handshake, `mesh_listen` sorts a new
connection by its source address. The *known* addresses are the other members' addresses from the
signed config and this server's `[[peer]]` addresses (DNS names resolved when either changes and
every 5 minutes). A known address may have 2 handshakes in progress per member at that address,
from a budget of 64. Every other source (a member whose address is listed nowhere, a member whose
connections come from another address, e.g. behind NAT, a [joining server](#joining-a-new-server)
fetching the signed config from its seed, or anyone scanning) shares a separate budget of 8
handshakes, at most 2 per address (IPv6: per /64); when it is full the oldest of them is dropped for
the new one, so a flood of idle connections cannot keep a joining server out for longer than its
retry. Every mesh connection must send its first byte within 2 s and authenticate within 5 s. A
member whose connections come from an address that is not its listed one still links, under the
small budget (its dials are retried, so a dropped one costs only a backoff).

### Startup checks

A server refuses to start (and a hot reload into such a configuration rolls back, the old process
running on) when: `admin_listen` is not loopback and `admin_token` is unset; `node.toml` is
group/world-writable; `key`, `client_key` (or the bootstrap key) has any group/other bit; `[upgrade]
binary` is not owned by root or the ircd user or lies in a group/world-writable directory. Admin API clients must send a
`Host` that is an IP address or `localhost`, no `Origin`, and `Content-Type: application/json` on
`POST`s (`ircd upgrade` does).

### Accounts

SASL logins (`PLAIN`, `EXTERNAL`) are checked by the **policy service** (`[policy]`; [design](design/policy-api.md), the
`authenticate` hook), on Undernet, cservice-api (`/irc/v1/sasl`), by a **service member** of the mesh
(`[sasl] backend = "service"`), or by the **P10 services** through the P10 gateway (`[sasl] backend = "p10"`); see
[Choosing the SASL backend](#choosing-the-sasl-backend). Without any of them
the `sasl` capability is not offered at all, as ircu2 offers it only while its SASL server (`sasl.server` of the
network config) is linked (`sasl_available`, `ircd/sasl.c`): `CAP LS` does not list it, `CAP REQ :sasl` is refused
(`NAK`) and `AUTHENTICATE` gets no answer before registration (ircu2's `m_sasl` ignores it without the capability).

```toml
[policy]
endpoints = ["https://api1.example.net:8443/irc", "https://api2.example.net:8443/irc"]  # replicas, tried in order
server_cert_sha256 = "<64 hex digits>"   # the service's certificate (a list for a rotation); and/or:
# server_key_sha256 = "<64 hex digits>"  # its public key, which a renewal with the same key keeps; and/or:
# ca_file = "/etc/ircu3/api-ca.pem"      # roots the service's chain must lead to, for the endpoint's host name
# client_cert = "..."                     # default: the mesh cert / key (the service pins it like a member)
# client_key = "..."
# token_file = "/etc/ircu3/api.token"    # bearer token (0600), only behind a TLS-terminating proxy; off by default
# timeout_ms = 5000                       # per endpoint attempt
# max_inflight = 64                       # requests at the service at once
# sasl_mechanisms = ["PLAIN", "EXTERNAL"] # what the `sasl` capability lists (EXTERNAL also needs a TLS listener)
```

- **Security**: the node authenticates to the service with **mutual TLS 1.3** using its own mesh certificate (the
  service pins the members' certificates, as the signed network config does); the node authenticates the service by
  its certificate's SHA-256 (`server_cert_sha256`) or its public key's (`server_key_sha256`; the certificate may be
  self-signed; any pin of either kind matches) and/or `ca_file`. `https://` needs a pin or `ca_file`. Each pin key
  takes one string or a list of up to 4: list the old and the new pin while the service's certificate is replaced. `http://` is accepted only to a loopback address (a sidecar), and in test-control builds.
- **Requests**: `POST <endpoint>/v1/sasl` with `{v:1, request_id, server, conn:{ip, tls:{cert_sha256}}, user:{nick},
  sasl:{mechanism, step:0, data}}`, `data` being the client's whole response in base64 (a TOTP code rides at the
  end of the PLAIN password; GNUWorld's EXTERNAL takes `<username> [<code>]`). The request id is
  `<server>-<conn>-<attempt>`; a request in flight at a hot reload is sent again by the new process with the same
  id.
- **PLAIN and the authzid**: the client's response goes to the service as sent (`authzid NUL authcid NUL
  password`); ircd itself only refuses an authzid that differs from the authcid. cservice-api refuses an **empty
  authzid** (`\0user\0pass`, `904`), as GNUWorld's `doXQSASL` does, and that parity is kept: clients must send the
  account name as authzid too (`user\0user\0pass`), which is what common clients do.
- **cservice-api's PLAIN always checks the password** (and the TOTP code at its end when the account has TOTP),
  also when the client presents a TLS certificate registered to the account: unlike GNUWorld, a registered
  certificate never stands in for the password. It still matters for CERTONLY accounts, which need it in addition.
  **EXTERNAL keeps GNUWorld's rule**: the certificate registered to the account is the credential and the response
  must be `<username> [<code>]` (an empty response, `+`, is refused).
- **Answers**: `allow` with `set.account {name, id}` logs in (the id is replicated with the account) and may carry
  `set.oper {class, scope}`, an operator grant as services' grants work (not for EXTERNAL); `deny` is `904` (the
  reason goes to the log only).
- **SASL fails closed**: a refused connection, TLS failure, timeout or 5xx tries the next endpoint; when none
  answers, or the answer is another status, not JSON, has an unknown `set` key or an account name longer than 12
  (ACCOUNTLEN) or with other characters, the login is `904` and the log says why (never the password). Nothing is
  cached. At most `max_inflight` requests run at once, 64 more wait (an address, an IPv6 `/64`, at most 4 of them),
  further ones fail at once.

#### Choosing the SASL backend

One backend per server, chosen in `node.toml`; there is never a fallback from one to the other:

```toml
[sasl]
backend = "service"                # "policy" (the default when [policy] is configured), "service" or "p10"
service = "x.undernet.org"         # with "service": a member of role "service" in network.toml
mechanisms = ["PLAIN", "EXTERNAL"] # with "service": what the `sasl` capability lists (default both;
                                   # EXTERNAL also needs a TLS client listener)
```

Which to use:

- **`policy`** (an account service such as cservice-api) and **`service`** (a service member of the mesh) are
  **split-tolerant**: every server reaches its own replicas or the service member over the mesh, so logins keep
  working on both sides of a split as long as the service is reachable there. Use one of them where you can.
- **`p10`** relays every exchange to the P10 services (GNUWorld's X) through the P10 gateway, exactly as an ircu2
  server does. It is for networks whose accounts live only in GNUWorld, or for a transition. It depends on the gateway
  member, its P10 link and the services server all being reachable: on a server cut off from any of them, logins
  answer `904 :The login server is currently disconnected.  Please excuse the inconvenience.` Off by default.

- Without `[sasl]`: the policy service when `[policy]` is there, else no SASL (as before).
- `backend = "service"` with a `[policy]` table, a `service` that is no service member, an unknown mechanism, or
  `backend = "policy"` without `[policy]`: the config does not load.
- The service member must hold the `sasl.answer` scope in its signed grant ([Service members](#service-members)); a
  verdict from any other member, or from it without the scope, is ignored. The client's whole response goes to it
  as a directed mesh query (PLAIN's `authzid NUL authcid NUL password`, EXTERNAL's certificate fingerprint and
  authzid); it answers success with the account (and its id) or failure. Unreachable, no answer within 10 s, or
  any other answer: `904` (fails closed, as the policy backend). A login is then exactly as with the policy
  backend: `900`/`903`, the account (and id) replicated, and an empty PLAIN authzid (`\0user\0pass`) refused with
  `904` by the server itself, as cservice-api refuses it.
- **Confidentiality**: mesh query frames are relayed by the members between the server and the service (over mesh
  mTLS): PLAIN passwords cross them. Use the service backend only where every member's operator may see them, or
  keep `[policy]` (docs/design/service-members.md §6).

With `backend = "p10"` (docs/design/p10-border.md, "SASL: relay to the P10 services"):

```toml
[sasl]
backend = "p10"    # no other keys: the mechanisms come from the P10 network config
```

- The P10 services configure it as on an ircu2 network, with the network config (`CONFIG`/`CF`): `sasl.server`
  (the services server, a server mask), `sasl.mechanisms` (comma-separated, e.g. `PLAIN,EXTERNAL,SCRAM-SHA-256`) and
  optionally `sasl.timeout` (seconds, default 30). The gateway keeps them from its P10 link; the mesh's own signed
  config does not carry them.
- The `sasl` capability is offered, with `sasl.mechanisms` as its value, while the gateway reports a services server
  matching `sasl.server` linked and past its burst (every server asks it every 10 s); otherwise it is not offered.
  The gateway is the `p10.gateway` of the applied network config; replies from any other member are ignored, and the
  gateway takes `XR` replies only from the services server it asked.
- Every `AUTHENTICATE` is relayed as it is (the services do the chunking and choose the mechanisms); a reply becomes
  `AUTHENTICATE <data>`, a login `900`/`903` (the account and its id replicated as with the other backends), a refusal
  `904` with the services' reason. No gateway, link or services server: `904 :The login server is currently
  disconnected.  Please excuse the inconvenience.` An exchange longer than `sasl.timeout`: `904 :Authentication timed
  out`. A registered user is named to the services by its numnick, so they can set its account with `AC`; for that
  the mesh's P10 server must be in the ircu2 network's `UWorld`.
- `backend = "p10"` with a `[policy]` table, or with `service` or `mechanisms`, does not load.
- **Confidentiality**: PLAIN passwords cross the mesh in query frames from the client's server to the gateway, then
  the P10 link (use TLS for it), as they cross an ircu2 network on the way to X. They are never logged.

SASL accounts are no longer configured in `node.toml`: a `node.toml` that still has `[[account]]` entries fails to
load (`invalid field account`, naming `[policy]`), in every build, so a network that used them notices. Move the accounts to the policy service (cservice-api) and configure `[policy]`, or remove the
entries to run without SASL.

### Connection limits

Client connections are admitted when they are accepted, before a TLS handshake costs anything (as
IRCu's `add_connection` runs `IPcheck_local_connect` first). In order, each refusal closing the
connection at once:

1. **Concurrent caps**, counted from accept until the connection closes, TLS handshakes included:
   `max_clients` (default 4096) over all client listeners, and optionally `max_clients_per_ip` per IPv4
   address or IPv6 /64 and `max_clients_per_48` per IPv6 /48 (both off by default: IRCu has no
   per-address limit on concurrent connections, and clone limits are enforced by services).
   IPv4-mapped IPv6 addresses count as IPv4. (`[[client]] maxlinks` and `[[class]] maxlinks` still apply at registration.)
2. **Handshakes in progress** (TLS and WebSocket listeners): `max_handshakes` (128) at once over all
   listeners and `max_handshakes_per_ip` (3) per address or /64, held until the TLS handshake and the
   WebSocket upgrade are done.
3. **IRCu's IP registry** (`[ipcheck]`): a host connecting too fast is refused. A plaintext
   connection is told `ERROR :Your host is trying to (re)connect too fast -- throttled` first; a TLS
   one is just closed (there is no TLS session yet to say it in). A connection whose TLS handshake
   then fails leaves the registry again.
4. **Deadlines**: the ClientHello must start within 3 s of accept and the handshakes (TLS, then the
   WebSocket upgrade) end within 10 s.

All of these count the address the TCP connection comes from, except on a proxy listener (`proxy =
"yes"` or `"cloudflare"`, below), where they count the client's address once the proxy has told it.
Until then such a connection holds one of the `max_handshakes` slots (not one of the per-address
ones: its TCP peer is the proxy, which carries many clients), and a PROXY header must arrive within 5
s of accept. If you set `max_clients_per_ip`, a gateway that connects many users from one address (a
WebIRC gateway, a bouncer host) needs it raised, as in IRCu, where such a gateway gets a `Client`
block with a large `maxlinks`. The defaults suit a public
server; a server that only local tools or tests connect to from one address (the Docker test
configs, for example) raises the per-address caps (and exempts every address in `[ipcheck]`).

Mesh connections have their own admission, see [Mesh links and dial
addresses](#mesh-links-and-dial-addresses).

### Client listeners: WebSocket and proxies (`[[port]]`)

`client_listen` (TLS) and `client_listen_plain` stay as they are. Further client listeners are
`[[port]]` tables, IRCu's `Port` blocks with the options of ircu2's WebSocket support and of its
`feat/proxy-protocol` branch:

| Key | Default | Meaning |
| --- | --- | --- |
| `address` | (required) | `ip:port` to listen on; every listener needs its own |
| `tls` | `false` | connections start with a TLS handshake (`client_cert`/`client_key`; kTLS under `[upgrade] enabled`) |
| `websocket` | `false` | clients speak WebSocket (RFC 6455) with the IRCv3 subprotocols `binary.ircv3.net` and `text.ircv3.net` |
| `proxy` | `"no"` | `"yes"`: a PROXY protocol header first; `"cloudflare"`: trust `CF-Connecting-IP` (needs `websocket`) |
| `mask` | none | an address or `addr/bits`, or a list: TCP peers outside it are closed before a byte is read |

`websocket_allowed_origins` (top level, ircu2's `WEBSOCKET_ALLOWED_ORIGINS`) lists the `Origin`s a
WebSocket upgrade may carry (exact, case-insensitive); empty (the default) checks nothing.

```toml
# WebSocket (ws://). Port 80 needs root: run on a high port and let a reverse proxy listen on 80.
[[port]]
address = "0.0.0.0:6080"
websocket = true

# WebSocket over TLS (wss://): browsers need it on HTTPS pages.
[[port]]
address = "0.0.0.0:6443"
websocket = true
tls = true

# WebSocket behind Cloudflare (orange cloud, Full SSL to the origin).
[[port]]
address = "0.0.0.0:6444"
websocket = true
tls = true
proxy = "cloudflare"
mask = ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"]   # Cloudflare's ranges (abridged)

# PROXY protocol (haproxy send-proxy / send-proxy-v2, nginx proxy_protocol, Cloudflare Spectrum).
[[port]]
address = "0.0.0.0:6667"
proxy = "yes"
mask = "10.0.0.0/8"

[[port]]
address = "0.0.0.0:6697"
tls = true
proxy = "yes"
mask = "10.0.0.0/8"
```

**WebSocket.** The upgrade request is a `GET` with `Upgrade: websocket`, `Connection: Upgrade` and a
`Sec-WebSocket-Key`; a stated `Sec-WebSocket-Version` must be 13. It may take 4096 bytes; anything
else is answered `400 Bad Request` and closed. The client's first of `binary.ircv3.net` and
`text.ircv3.net` is chosen; a client offering neither gets text frames and no
`Sec-WebSocket-Protocol` in the answer, as with ircu2. Each message is one IRC line (a trailing CRLF
in it is dropped; one longer than an IRC line with tags is cut there and the rest dropped, so it
fails as an overlong line would over TCP); fragments are joined; every client frame must be masked
(an unmasked one ends the connection with Close 1002). Ping gets a Pong with the same data, Close a
Close (1000), and the connection ends. Each line to the client is one frame without its CRLF: text
frames carry it with every invalid UTF-8 byte replaced by U+FFFD (ircu2 `sanitize_utf8`), binary
frames carry it as is. When the server closes a WebSocket client its `ERROR` (if any) is followed by
a Close. Nothing else changes: lookups, ident, IPcheck, classes, SASL, Hydra and resumption work as
for any client, and a hot reload carries a WebSocket connection with its framing state.

**`proxy = "yes"`.** One PROXY protocol header (v1 text or v2 binary, told apart automatically) is
read before any other byte, before the TLS ClientHello on a TLS port. Its source address is the
client's: admission, IPcheck, `[[client]]` blocks, G-lines, DNS and WHOIS use it. There is no ident
query (the TCP peer is the proxy) and the user name keeps its `~` while ident lookups are on. The TLS
certificate still counts (the session may be end to end: Cloudflare Spectrum passthrough, haproxy in
TCP mode), so SASL EXTERNAL works through such a proxy. The connection is closed without a word when
its first bytes are not a valid PROXY header, on `PROXY UNKNOWN`, an unsupported address family, an
unspecified source (`0.0.0.0`, `::`), a header over 1024 bytes, no header within 5 s, and when the
client's address is throttled or over a cap (nothing may be written before the header, and a TLS
client cannot read plaintext). A v2 `LOCAL` header (a proxy's health check) keeps the socket's
address. A WebSocket port may use it too (the header, then TLS, then the upgrade).

**`proxy = "cloudflare"`** (WebSocket only): the upgrade request's `CF-Connecting-IP` is the
client's address and must be a valid one (else `400`); IPcheck and the caps wait for it. No ident
query, `~` as above, and on a TLS port the certificate is not taken (it is Cloudflare's edge's, not
the user's). The header counts only on such a listener: a plain WebSocket port ignores it, so a
client cannot claim an address by sending it.

> **SECURITY: firewall proxy ports.** Anyone who can reach a `proxy = "yes"` port directly can claim
> any address in a PROXY header, and anyone who can reach a `proxy = "cloudflare"` port can send any
> `CF-Connecting-IP`. ircu3 does not verify the sender. Firewall such ports so only the proxy's
> address ranges can connect; as a second layer, `mask` on the `[[port]]` is checked against the real
> TCP peer and restricts the port to the proxy's ranges (ircd warns at start about a proxy port
> without one).

ircu3 has no `server` or `webirc` ports (servers link on `mesh_listen` and `p10_listen`, `WEBIRC` is
accepted on any client listener), so ircu2's rule against proxy modes there does not arise.

### DNS, ident and WebIRC

Lookups are on by default, as in IRCu: a client's host is its
forward-confirmed DNS name (else its IP) and its user name is its identd's answer (else `~` + the
`USER` name). DNS uses the system resolver configuration (`/etc/resolv.conf`); the ident query goes
from the address the client connected to, to its port 113. Turn either off in `[lookup]` where
there is no DNS or no client runs an identd. At most `max_inflight` connections are looked up at
once (DNS and ident of one connection take one slot); a connection arriving while all are taken is
not looked up but answered at once as if its lookups had timed out (`*** No ident response`,
`*** Couldn't look up your hostname`), so it registers with its IP and a `~` user name. `WEBIRC` is accepted on any client listener (ircu3 has
no WebIRC ports), but only before `USER` and only from a `[[webirc]]` block's hosts with its
password (argon2id, checked on a blocking thread like SASL); the connection then takes the given IP
and host, the IP registry counts the given IP, and the `USER` name is used without `~`. The gateway's TLS
certificate never passes to the client; the client counts as on TLS (`+z`) only when the gateway sends the IRCv3
option `secure` (`WEBIRC <password> <gateway> <host> <ip> :secure`) and its own connection is TLS.

### Operators

`[[oper]]` entries follow IRCu's Operator blocks: the entry is found by name and by
the client's `user@host` (a host part that parses as `addr` or `addr/bits` is matched against the
client's IP), then the client certificate if the entry lists `cert_sha256` fingerprints (a required
second factor, `532` otherwise), then the entry's class must be defined by the signed network config
(`491` otherwise), then the password, argon2id-verified on a blocking thread like SASL (`464`; no
matching entry: `491`). A success gives `+o`, `+w`, `+s` and `+g` and IRCu's operator server notice
mask, and a notice naming the class and its scope; every failure is a `Failed OPER attempt` server
notice. Three failed `OPER`s close the connection (`Too many failed OPER attempts`; SASL closes after three
failures as before), and an address (an IPv6 `/64`) with five `OPER`/SASL failures backs off: its checks fail at
once without hashing for 2 s, doubling per further failure up to 5 min, forgotten after 10 min without one. At
most 64 `OPER` checks wait for a hashing slot, and one address holds at most 4 of SASL's 64 waiting places.
Hashes of `[[oper]]` and `[[webirc]]` entries with argon2 parameters below `ircd hash-password`'s are warned about
at load, as account hashes are. **Operator classes** are network-wide, defined in `network.toml` and signed with the rest:

```toml
[oper_class.netadmin]
privs = ["kill", "gline", "jupe", "rehash", "restart", "die", "set", "see_opers", "whox", "display"]
scope = "network"            # or member names: ["hub1", "leaf2"]

[oper_class.leafop]
privs = ["kill", "rehash", "whox"]
scope = ["leaf1", "leaf2"]
```

Without any `[oper_class.*]` table the defaults `helper`, `oper` (IRCu's global operator privileges) and
`admin` (all) are signed. Besides IRCu's privilege names a class may hold ircu3's `squit`, `connect` and
`close` (the commands of the same names; `oper` and `admin` have them, `helper` does not). A config that
names them can be read only by builds that know them: sign it after every server is upgraded, and re-sign
a config signed by an older build (its `oper`/`admin` classes lack the three) so its operators can SQUIT,
CONNECT and CLOSE again. A class's privileges and scope are resolved live: a new signed config changes
what its operators may do at once, and removing a class de-opers the operators who used `OPER` for it.
The scope says where a command may take effect (the server of a KILL's victim; G-lines, jupes and channels
need `"network"`). Services may grant any class with a SASL login (the policy service's `set.oper`); SASL EXTERNAL
logs in only. Server notices are
`:<server> NOTICE * :*** Notice -- <text>` to the local clients whose mask asks for them
(`MODE <nick> +s <mask>`, `+<bits>` to add, `-<bits>` to remove; IRCu's bits, plus ircu3's
`262144` nick changes, `524288` other servers' clients and `1048576` mesh details, see
[Server notices of mesh links](#server-notices-of-mesh-links)). Each server
derives them from what it sees; none travel the mesh. Operator status is replicated (it
survives a hot reload and follows a migrating Hydra session).

### Server notices of mesh links

Each server tells its own operators how its mesh links progress, from what its node sees; like IRCu's
`sendto_opmask_butone`, none of these notices crosses the mesh. The lines that matter in daily operation are on
the default masks: `SNO_NETWORK` (`1024`, in every `+s` without a mask) and `SNO_OLDSNO` (`1`, in an operator's
default). The details are on ircu3's opt-in `SNO_MESH` (`1048576`, operators only: `MODE <nick> +s +1048576`).

| Stage | Mask | Example |
|---|---|---|
| A link refused before its handshake completed (no common protocol version, a Hello from another server than the certificate's, a hold-down, a Hello timeout, the connection lost during the handshake) | `SNO_NETWORK` | `Link with hub2.example.net refused: hello timeout.` |
| The handshake completed (the peer's Hello was accepted) | `SNO_OLDSNO` | `Link with hub2.example.net established.` |
| The same, with the protocol version the link speaks, the peer's active rules version, and whether the peer is ready or still joining | `SNO_MESH` | `Handshake with hub2.example.net complete: protocol 2, rules 1, hub2.example.net is ready.` |
| This server holds everything the peer held at the handshake: the events it lacked then, and the time since the handshake (the mesh's counterpart of IRCu's `Completed net.burst from <server>.`) | `SNO_NETWORK` | `Synced from hub2.example.net: 1842 events in 0.6 s.` |
| The peer holds everything this server replayed to it at the handshake | `SNO_MESH` | `hub2.example.net synced from us: 12 events in 0.7 s.` |
| The link moved to another mesh protocol version without being dropped (after a hot upgrade of both ends) | `SNO_MESH` | `Link with hub2.example.net now on protocol 3.` |
| The established link went down, with the reason when this server closed it (`Ping timeout`, `peer not keeping up`, `superseded by a new link`, `link dropped by operator`, `peer bye: shutdown`, …); without one when the connection was lost | `SNO_NETWORK` | `Link with hub2.example.net closed: Ping timeout.` |
| This server became ready (it serves clients on the network's state), after a start, a rejoin or a snapshot adopted | `SNO_NETWORK` | `This server is ready: joined with 2 linked servers in 2.3 s.` |
| The same, when no ready server answered in time and it started the network on its own | `SNO_NETWORK` | `This server is ready: no ready server answered, started on its own in 5.0 s.` |
| This server stopped being ready: it rejoins (a genesis that met a network ahead of it), adopts a snapshot, or halted | `SNO_NETWORK` | `This server is no longer ready: halted: removed from network.` |
| The branch lost servers (a `Partition`) or merged with another (a `Merge`) | `SNO_NETWORK` | `Partition: this branch continues with hub1.example.net leaf1.example.net` |

Each link stage is noticed once per link: a new link to the same peer starts over. A link with nothing to catch up
on is synced both ways right after its handshake (`0 events`). "Synced from" counts the peer's events this server
lacked, as a joining server's join target counts them (events of another branch only once a `Merge` places them on
this one); "synced from us" counts the events this server replayed to the peer and comes once the peer acked the last
of them, or its beacons show it holds everything up to them (a joining peer only once it is ready). Clients register
only once a server is ready, so the readiness lines are also written to the server's log (target `ircu3::log`). A
config halt keeps its own notice on `SNO_OLDSNO` ([Network config notices](#network-config-and-membership-changes-networktoml)).

A link that keeps failing does not flood `SNO_NETWORK`: per peer, at most one refused or closed line a minute. Those
within the minute are held back and counted, and the next one shown tells how many: `Link with hub2.example.net
closed: Ping timeout. (3 more in the last 75 s)`. While lines are held back, the same peer's other link lines are
held back too, until the minute is over, so a link that comes and goes shows one close and then nothing until it
settles. Flap damping limits how often such a link can come back at all ([Netsplits](#netsplits)). The P10 gateway
keeps IRCu's own texts for its P10 link: `Completed net.burst from <server>.` and `<server> acknowledged end of
net.burst.` (`SNO_NETWORK`), on every server ([gateway.md](gateway.md)).

`/summary` has the same stages per link: `links[].synced_ms` (when this server synced from the peer) and
`links[].peer_synced_ms` (when the peer synced from it), wall times in ms, `null` before.

### Admin API

`GET /state` returns the entire network state: every user's nick, ident, real host
and IP address, account and away message, every channel with its key, ban and exception lists, and
the mesh topology. `GET /summary` is a compact view of the same, cheap to poll every second:
server name, id, incarnation and `version` (see [Versions](#versions)), ready/halted/stalled, phase, majority, rules version, the network
config's version, members and links, `state_hash`, `log_len`, links (peer, handshake or
established, and the mesh `protocol` version negotiated with the peer), reachable and visible
servers, `visible_to_network` with `unseen_by` (reachable servers known not to show this one) and `hidden_reachable` (reachable servers not shown here), every known
server with whether it is reachable or excluded, user and channel counts, users (nick, home server, account) and channels (name, members
with `@`/`+` prefixes, mode letters, limit and topic; not the key). It leaves out the state
internals, the network config chain, sequence vectors, frontiers and the archive, but still names
every user and channel, so it gets the same protection. `GET /summary?brief=true` leaves the user and channel lists
out (`users` and `channels` are empty; the counts stay, and `servers[].users` counts each server's users), so a poller
that only draws the mesh does not fetch more as the network grows. Per link end, as far as this server knows it, it also has
`link_holds` (its hold-downs: an operator `SQUIT` or flap damping, each with `peer`, `cause` `operator` or `flapping`,
and `remaining_ms`) and `dials` (the configured link neighbours it dials and has not reached since its last link to
them: `peer`, `failures` in a row, the latest `error`, `failing_since_ms` and `last_failure_ms`). Other servers'
holds and failing dials come with their beacons: `mesh[].link_reports`, one per link
neighbour, with `peer`, `since_ms` (since when the link is in its state; `null` when not linked since that server
started), `hold` (`cause`, `until_ms`) and `dial` (`step`, `error`, `failures`, `failing_since_ms`), times on that
server's clock; `null` for a server whose reports have not been heard. `mesh[].version` is each server's version
string, `null` while unknown (until the server's first topology arrives, or for one that reports no version).
`links[].established_ms` is when each of this server's links was established. The [network admin UI](#network-admin-ui-ircu3-admin) draws the mesh from
`/summary`. A `ready` server whose `visible_to_network`
stays false is an outage that looks healthy otherwise: other servers' clients do not see its users.
`ircd` logs a warning (`ready but not visible to the network for 30 s: ...`) once such a gap has
lasted 30 s, and again when it ends (split-semantics.md, "Visible to the network"). Keep `admin_listen` on loopback (`127.0.0.1:8080`, as above) or a private
management network. Set `admin_token` to require `Authorization: Bearer <token>` on every admin
endpoint (`401` otherwise; the token is compared in constant time):

```sh
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/state
```

`ircd` refuses to start when `admin_listen` is not a loopback address and `admin_token` is not set
(`0.0.0.0` counts as not loopback), and warns when it listens on a non-loopback address with a
token. The Docker image `EXPOSE`s 8080 for the test harness only (whose nodes get a token, see
below); do not publish it in production.

The API is for tools, not browsers, and refuses what a web page could make a browser send it:

- a request whose `Host` header is not an IP address (`127.0.0.1:8080`, `[::1]:8080`) or
  `localhost` gets `403` (DNS rebinding: a name the attacker controls pointed at `127.0.0.1`);
- any request with an `Origin` header gets `403` (cross-site requests);
- a `POST` without `Content-Type: application/json` gets `415` (HTML forms cannot send it).

`curl`, `ircd upgrade` and the harness send what it needs; with `curl -X POST` add
`-H 'Content-Type: application/json'`. At most 2 `/state` requests are served at once (others wait up
to 5 s, then `503`), and a connection must send a request's headers within 10 s.

**Lookups.** Three endpoints find users and channels without fetching the whole state. Each reads the node's state in
place, in casefolded key order, and stops after `limit` matches (default 50, at most 200) or after 10,000 entries
read, whichever comes first; `next` is then an opaque cursor to pass as `cursor` for the following page (`null` at the
end), and `scanned` says how many entries this page read. A page may come back with fewer than `limit` matches, even
none, and a cursor: the walk stopped at its budget and goes on from there. Masks match as in `WHO` and G-lines: `*`
and `?` wildcards, `\` escapes, rfc1459 casefolding. A mask whose start has no wildcard (`alice*`) reads only the keys
with that prefix. Queries longer than 512 bytes, a bad `limit` or cursor, or an unknown parameter get `400`.

- `GET /lookup/users?q=<mask>&limit=<n>&cursor=<c>&real=<bool>`: users by casefolded nick. A mask without `!` or `@`
  matches the nick; otherwise it is completed to `nick!user@host` (`user@host` → `*!user@host`, `nick!user` →
  `nick!user@*`) and matched against the shown host and, unless `real=false`, the real host and the IP address. Each
  user has `nick`, `user`, `host` (shown), `real_host`, `ip`, `realname`, `account`, `server` (id) and `server_name`,
  `umodes`, `oper`, `channels` (`count` and the `first` five names), `connected_ms`, `away` and, for a Hydra session,
  `hydra` (`generation`, `standbys`).
- `GET /lookup/channels?q=<mask>&limit=<n>&cursor=<c>`: channels by casefolded name, each with `name`, `members`,
  `ops`, `voices`, `modes` (as a non-member sees them: the key is `*`), `topic` (`text`, `set_by`, `set_at_ms`), `ts`
  (seconds), `created_ms` and the number of `bans`.
- `GET /lookup/channel?name=<#chan>&limit=<n>&cursor=<c>`: one channel (`channel`, as above) and a page of its
  `members` by casefolded nick (`nick`, `prefixes` `@`/`+`, `delayed`, `user`, shown `host`, `account`); `404` if
  there is no such channel.

```sh
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8080/lookup/users?q=*!*@*.example.org&limit=20'
```

`GET /network-chain` returns the signed network config chain the node runs, `{"chain": [...]}`, exactly as the
node holds it (the form a seed hands a joining member and the network cache keeps; `{"chain": []}` before any config
was signed): only admin-signed configs and what every verifier recomputes or checks with them (parent links, quorum
proofs, merge entries), nothing unsigned that is trusted and nothing private to the node. It is for services outside
the mesh that follow the network's membership (cservice-api's member pins, see "Network config" below). The chain is
not public (members, certificate pins, addresses, operator classes: a seed serves it to members only), so it sits
on the admin API behind the same guards. To let a service fetch it without the admin token, set
`network_chain_token` (only next to `admin_token`, and different from it): that token reaches `GET /network-chain`
and nothing else (`401` everywhere else). With `admin_listen` on loopback the service needs a local relay or must run
on the host; otherwise put the admin listener on a private management network (which needs `admin_token` anyway).
The chain's head entry id is its `ETag` (`"<64 hex digits>"`; none for an empty chain).

`GET /network-config` returns the config the network runs now and the chain head it is the config of:
`{"head": "<64 hex digits>", "version": <n>, "config": {...}}`, the head also as `ETag`; `404` before any config was
signed. `ircd network export` turns the answer into a `network.toml`. `POST /network-config` takes a signed config
(see the next section) and, to protect against lost updates, a precondition on the config it was edited from:

| Request header | Meaning |
| --- | --- |
| `If-Match: "<head>"` | accept only while the chain head is still `<head>` (the `ETag` of the config the edit started from) |
| `If-None-Match: *` | accept only while no config has been signed (a network's first config) |
| neither | no check |

The server checks the precondition in the same step that creates the config's event, so of two configs edited from
the same head and posted to the same server only the first is accepted. The other gets `412 Precondition Failed`,
`{"accepted": false, "error": "stale", "head": "<the head now>"}` (`null` with no config), with that head as `ETag`;
nothing changes. A malformed precondition (not one quoted lowercase head id, both headers, `If-None-Match` other than
`*`) gets `400`. The other answers are as before: `200`/`202` accepted, `409` refused with the reason, `503` stopped.

The check happens on the server posted to. A config posted to *another* server at the same moment (within the time
the event takes to spread, usually under a second) is not seen by it: both can be accepted, the one signed later
replacing the other, or the one signed first can arrive second and be refused as `not newer` by every server. Read
`GET /network-chain` after a post to tell which happened: the new `Signed` entry's `parent` is the head you edited
(applied), another head (applied over a change you had not seen), or the entry is missing and the head is as new
(overtaken). `ircd network push` and `ircd network edit` do all of this; see the next section.

With `[metrics] on_admin = true` the admin API also serves `GET /metrics`, behind the same token and guards (see
[Metrics (Prometheus)](#metrics-prometheus)); without it `/metrics` is `404` here.

The test harness gives every node it starts a token (`IRCU3_HARNESS_ADMIN_TOKEN`, else one
generated once and kept in `~/.config/ircu3/harness-admin-token`) and sends it from `irc-up`, its
admin UI and `s2s-tap`.

### Metrics (Prometheus)

A server can serve its health, the mesh as it sees it, user and channel counts and its counters as Prometheus
metrics, for Grafana dashboards (a Node Graph of the mesh, history) and alerts. It is off unless `node.toml` (or
`gateway.toml`: `ircu3-gateway` serves the same, plus its P10 link) has a `[metrics]` table:

```toml
[metrics]
listen = "127.0.0.1:9615"   # a listener of its own that serves GET /metrics only
# token = "<random token: 16 to 256 printable characters, no spaces>"
# on_admin = true           # also GET /metrics on admin_listen, behind admin_token
```

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | none | A listener of its own, `ip:port` (not a listener address already in use), that answers `GET /metrics` and `404` to anything else. Prometheus needs no admin token for it. |
| `token` | none | A bearer token `listen` requires (`Authorization: Bearer <token>`, `401` otherwise), 16 to 256 printable ASCII characters without spaces, different from `admin_token`. Only with `listen`. |
| `on_admin` | `false` | Serve `GET /metrics` on the admin API too, behind `admin_token` like every admin endpoint. Needs `admin_listen`. |

Set `listen`, `on_admin = true` or both; a `[metrics]` table that serves nothing is refused. Without the table there
is no `/metrics` anywhere (the admin API answers `404`). The metrics carry no user, channel, address or key pin, but
they do name every member and link, which are not public: like `admin_listen`, `ircd` refuses a `listen` that is not a
loopback address unless `token` is set. Without a token the listener applies the admin API's browser guard (a `Host`
that is not an IP address or `localhost`, or an `Origin` header, gets `403`), so scrape it by IP address; with a token
any `Host` is accepted. Scraping through `on_admin` goes through the admin API's guard too.

A hot reload does not hand the metrics listener over: the old process closes it at the switch and the new one binds it
as soon as the address is free (a scrape in between fails). An address in use at a fresh start fails the start.

The response is the Prometheus text format (`text/plain; version=0.0.4`). Each scrape takes one snapshot of the
node, as `GET /summary` does. The families, with their labels (`member` is a member's name; a link's `a` is the name
that sorts first, `b` the other):

| Metric | Type | Value |
| --- | --- | --- |
| `ircu3_up` | gauge | 1 |
| `ircu3_build_info{version,build}` | gauge | 1; the version string ([Versions](#versions)) and the build id (`GET /upgrade/status`'s `build`) |
| `ircu3_process_start_time_seconds` | gauge | when this process started (a hot reload starts a new one), Unix seconds |
| `ircu3_server_info{member,id,program}` | gauge | 1; this server, `program` `ircd` or `ircu3-gateway` |
| `ircu3_ready`, `ircu3_halted`, `ircu3_majority` | gauge | 0 or 1, as in `GET /summary` |
| `ircu3_network_config_version` | gauge | the running network config's version (absent before the first) |
| `ircu3_member_info{member,id,role}` | gauge | 1 for every member of the running network config; `role` `hub`, `leaf`, `service` or `gateway` |
| `ircu3_member_votes{member}` | gauge | the member's vote weight |
| `ircu3_member_reachable{member}` | gauge | 1 if this server reaches it through the mesh (itself included) |
| `ircu3_member_on_side{member}` | gauge | 1 if it is on this server's side of the last split (every member while there was none) |
| `ircu3_link_configured{a,b}` | gauge | 1 for every link of the running network config |
| `ircu3_link_up{a,b}` | gauge | 1 if both ends are reachable and report the link established, else 0; from the beacon digests `GET /summary`'s mesh section shows, for every configured link and any other link a server reports |
| `ircu3_soft_split_servers` | gauge | servers a split cut off whose users clients still see |
| `ircu3_users{member}` | gauge | users on each member, as this server's state holds them |
| `ircu3_users_total`, `ircu3_channels_total` | gauge | users and channels in this server's state |
| `ircu3_local_clients` | gauge | registered clients connected to this server |
| `ircu3_server_links` | gauge | members this server has an established mesh link with |
| `ircu3_events_created_total`, `ircu3_events_applied_total`, `ircu3_rewinds_total` | counter | events created here, events applied, rewinds |
| `ircu3_mesh_bytes_sent_total`, `ircu3_mesh_bytes_received_total` | counter | bytes on mesh links |
| `ircu3_partitions_emitted_total`, `ircu3_merges_emitted_total`, `ircu3_merges_applied_total` | counter | splits this server declared as its side's leader, heals it led, heals applied |
| `ircu3_adoptions_total`, `ircu3_snapshot_joins_total`, `ircu3_gap_requests_total` | counter | state adoptions, joins by snapshot, requests for missing events |
| `ircu3_confirm_timeouts_total`, `ircu3_query_timeouts_total` | counter | own events not confirmed in time, own queries not answered in time |
| `ircu3_protocol_mismatches_total`, `ircu3_flap_holds_total`, `ircu3_links_superseded_total` | counter | mesh links closed for no common protocol version, links held down by flap damping, silent links replaced by a new one |
| `ircu3_service_refused_total` | counter | service member events their grant refused |
| `ircu3_network_downgrades_total`, `ircu3_resolution_drift_total` | counter | must stay 0 |
| `ircu3_messages_dropped_total{reason}` | counter | client messages dropped between servers: `duplicate`, `overflow`, `out_of_window`, `stale`, `too_large`, `gap_skipped`, `dependency_timeout`, `hidden_timeout`, `hold_ended`, `hold_overflow` |
| `ircu3_events_dropped_total{reason}` | counter | received events dropped: `duplicate`, `pending`, `pending_expired`, `incarnation`, `unknown_origin`, `foreign_hold` |
| `ircu3_upgrades_total{outcome}` | counter | hot reloads as this process saw them: `succeeded` is 1 in a process an upgrade started, `failed` counts the upgrades it rolled back |
| `ircu3_upgrade_freeze_seconds` | gauge | how long the upgrade that started this process froze clients and links (absent otherwise) |
| `ircu3_p10_link_open` | gauge | gateway only: 1 while its P10 link gate is open (`p10_link: "open"`) |
| `ircu3_p10_link_up` | gauge | gateway only: 1 while it holds a registered P10 link |
| `ircu3_p10_servers`, `ircu3_p10_users` | gauge | gateway only: P10 servers and users behind the gateway |

The counters are the node's (`GET /state`'s `counters`): they carry across a hot reload and start from zero when the
server restarts. A successful upgrade ends the process that ran it, so count upgrades with
`changes(ircu3_process_start_time_seconds[1d])`. There is no link round-trip time: the beacons do not measure one.

**Scraping.** Every server serves its own view; scrape them all, so a server that is down or cut off still shows up
in the others' `ircu3_member_reachable` and `ircu3_link_up`:

```yaml
scrape_configs:
  - job_name: ircu3
    # With [metrics] token:
    # authorization:
    #   type: Bearer
    #   credentials_file: /etc/prometheus/ircu3-metrics.token
    static_configs:
      - targets: ["10.0.0.11:9615", "10.0.0.12:9615", "10.0.0.21:9615"]
```

Without a token the listener is on loopback, so run Prometheus (or an agent that forwards to it) on each host and
scrape `127.0.0.1:9615`. Through the admin API (`on_admin`), use the admin token and an IP address target:
`metrics_path: /metrics`, `authorization: {type: Bearer, credentials_file: ...}`, `targets: ["127.0.0.1:8080"]`.
Do not add target labels named `member`, `id`, `role`, `a` or `b`: Prometheus would rename the metrics' own labels
(`exported_member`, ...).

**Grafana: a ready dashboard.** [`contrib/grafana/ircu3.json`](../contrib/grafana/ircu3.json) imports as-is (*Dashboards → New → Import*, then choose the Prometheus data source; Grafana 10.3 or later). It has the health tiles, the mesh as a Node Graph with a links and a members table, and the time series below, all from the view of the server picked in its `View from` variable. The rest of this section builds the same panels by hand.

**Grafana: the mesh as a Node Graph.** Add a dashboard variable `instance` (query
`label_values(ircu3_up, instance)`) to choose whose view to draw, and a Node graph panel with two Prometheus queries,
both with *Format* `Table` and *Type* `Instant`:

- `nodes`, one row per member, its value 1 if this server reaches it:

  ```promql
  max by (member, role) (ircu3_member_info{instance="$instance"})
    * on (member) group_left ()
  max by (member) (ircu3_member_reachable{instance="$instance"})
  ```

- `edges`, one row per configured link, its value 1 if the link is up; `label_join` makes the unique `id` an edge
  needs:

  ```promql
  label_join(
    max by (a, b) (ircu3_link_configured{instance="$instance"})
      * on (a, b) group_left ()
    max by (a, b) (ircu3_link_up{instance="$instance"}),
    "id", "--", "a", "b")
  ```

Then the transformations, which apply to both frames (a field a frame does not have is skipped):

1. *Organize fields by name*: hide `Time`; rename `member` to `id`, `role` to `subtitle`, `a` to `source`, `b` to
   `target` and `Value` to `mainstat`. The panel now reads the first frame as its nodes (`id`, `subtitle`,
   `mainstat`) and the second as its edges (`id`, `source`, `target`, `mainstat`).
2. *Add field from calculation*: mode *Binary operation*, `mainstat` `*` `1`, alias `color`. A node's (and, on
   Grafana versions that colour edges, an edge's) colour comes from this field.

In the panel's field options set *Color scheme* to *From thresholds* with base red and 1 green, and a value mapping
on `mainstat`: 1 to `up`, 0 to `down`. Members a server cannot reach are drawn red, and so are links that are down.
To show each member's users on its node instead, use `ircu3_users` in place of `ircu3_member_reachable` in the
`nodes` query and give the node colours their own thresholds (or drop step 2).

**Grafana: history.** Time series panels, legend `{{member}}` or `{{reason}}`:

| Panel | Query |
| --- | --- |
| Users per member | `max by (member) (ircu3_users{instance="$instance"})` |
| Members reachable | `sum(ircu3_member_reachable{instance="$instance"})` against `count(ircu3_member_info{instance="$instance"})` |
| Configured links down | `count(ircu3_link_up{instance="$instance"} == 0 and on (a, b) ircu3_link_configured{instance="$instance"}) or vector(0)` |
| Mesh traffic | `rate(ircu3_mesh_bytes_sent_total[5m])`, `rate(ircu3_mesh_bytes_received_total[5m])` |
| Dropped messages | `sum by (reason) (rate(ircu3_messages_dropped_total{instance="$instance"}[5m]))` |
| Splits and heals | `increase(ircu3_partitions_emitted_total[1h])`, `increase(ircu3_merges_applied_total[1h])` |

Alert rules worth having: `up{job="ircu3"} == 0` (a server down), `ircu3_ready == 0` or `ircu3_halted == 1` for a few
minutes, `ircu3_majority == 0`, a configured link down for 5 minutes (`ircu3_link_up == 0 and on (a, b)
ircu3_link_configured`), `ircu3_soft_split_servers > 0` for longer than a netsplit takes, and any increase of
`ircu3_network_downgrades_total` or `ircu3_resolution_drift_total`.

### Files

`node.toml` holds the account hashes and the admin token, and the key files are the
server's identity. `ircd` refuses to start when:

- `node.toml` is writable by group or others (`mode & 0o022`; readable by them only warns);
- a private key is accessible by group or others (`mode & 0o077`): the mesh `key`, `client_key`,
  and the key a joining server bootstraps with;
- `[upgrade] binary` is not owned by root or the user ircd runs as, is writable by group or others,
  or sits in a directory group or others may write. The binary an upgrade starts (configured or the
  running one) is checked again just before it is started.

`chmod 600` `node.toml` and the keys, owned by the ircd user (`chown ircu3: ...` with the systemd
unit; see [INSTALL.md](../INSTALL.md#install)). The Docker entrypoint does this for `/etc/ircu3/node.toml` and `/etc/ircu3/certs/*.key`
unless they are mounted read-only. `--pidfile` is written through a fresh temporary file
(`O_EXCL|O_NOFOLLOW`) renamed over the pidfile, so a symlink planted at either path is replaced, not
followed. The hot-reload state handed to the successor carries the kTLS traffic secrets; both
processes wipe their copy of it once sent or read.

### Client certificate

Without `client_cert`/`client_key` the client listener serves the mesh
certificate, whose private key is the server's identity in the mesh. In production give the client
listener its own certificate and key (`client_cert`, `client_key`), ideally one issued by a public
CA for the name clients connect to, so the mesh key never has to live where client-facing TLS
termination or certificate renewal tooling can reach it, and a client-side compromise or rotation
does not touch the mesh pins.

## P10 gateway (`ircu3-gateway`)

A network links to P10 servers, GNUWorld or an ircu2 network, through a gateway member: a mesh member of role
`gateway` that runs its own program, `ircu3-gateway`, on a `gateway.toml`, and takes no IRC clients. `ircd` refuses
to run a gateway member and the P10 keys (`p10_listen`, `[[p10_link]]`). Setting one up, `gateway.toml`, its P10
links, the hub lease, moving the link to another gateway and upgrading it are in [gateway.md](gateway.md).

## Network config and membership changes (`network.toml`)

A complete, commented `network.toml` with every table (members of each role, links, `[features]`, `[limits]`,
`[quorum]`, `[settings]`, `[jupe]`, operator classes, `[p10]`, registration checks, `[sline]` and a service grant) is
[`examples/network.toml`](../examples/network.toml).

The member list in `network.toml` is where a network starts. To add or remove servers later, the
network admin signs a new network config with an ed25519 key and hands it to any server; the
servers adopt it once a majority of the votes has accepted it, then pin the new members'
certificates, dial the new members they list as `[[peer]]` and drop removed servers (and their users).

```sh
ircd network keygen --out admin.key          # secret key file (mode 0600, required); prints the public key
# every node.toml:  network_admin_key = "<public key>"
ircd network sign --key admin.key --out v1.json network.toml
curl -H 'content-type: application/json' --data-binary @v1.json http://127.0.0.1:8080/network-config
```

To roll out a change, edit `network.toml` (add or remove `[[member]]` and `[[link]]` entries, change a table) and
sign it again; post the result to any server as above.

**The on-disk `network.toml` only bootstraps; the signed config wins.** A server reads the file named by
`network_config` at start to know its first peers and their pins, and runs on it only until it holds a signed config.
From then on the signed chain alone decides the members, pins, links and every table; a signed config that verifies
under the pinned `network_admin_key` always replaces the file, never the other way round. `REHASH` (SIGHUP) reloads
the server's own settings and `[[peer]]` list from `node.toml` but keeps the signed config, and so does a hot reload. A server whose file is older than the network's signed config, listing members since removed or
lacking members since added, still links, takes the signed config and shows up: it only needs the file to pin at
least one of its link neighbours under the certificate that neighbour uses now. A restarted process starts from the
file again until it has linked, so after each change copy the `network.toml` you signed to every server (or run the
server without one, from a seed and its `network_cache`, see [Joining a new server](#joining-a-new-server)).

**Config versions.** Every signed config carries a version, and a server accepts a new config only if its version is
above the one the network runs (the first config may take any version from 1). `ircd network sign` sets the version
itself: the signing time in Unix milliseconds, so successive configs signed on a machine with a sane clock are always
newer and nobody has to track the last number. When the network's split sides merge with different configs, the
merged config takes the highest side's version plus one; the next config you sign is still newer, since the signing
time is far above that.

To guard against a signing machine whose clock is behind the one that signed the current config, give the tool the
current config with `--current`: the chain from `GET /network-chain`, a node's `network_cache` file or the last
signed config file. The tool then refuses to sign a version that is not above it and says so:

```sh
curl -s -H "Authorization: Bearer $CHAIN_TOKEN" http://127.0.0.1:8080/network-chain > chain.json
ircd network sign --key admin.key --current chain.json --out next.json network.toml
```

Correct the clock, or set the version by hand with `--version <n>` (any number above the current version); the
override is meant for tests and recovery. Without `--current` the tool does not check, and a server refuses a config
that is not newer (`not newer`). `--current` also takes the answer of `GET /network-config`.

**Network config notices.** Each server tells its own operators when the config it runs changes, in one line on the
network notice mask (`SNO_NETWORK`, `+1024`, in the operator default with the net junctions and breaks); nothing is
relayed, so nobody sees a change twice:

```
*** Notice -- Network config version 1797776817549 applied (head 545356e4dad4, proposed at hub1.example.net): 3 changes
*** Notice -- Network config version 1797779000000 applied (head 0b1c2d3e4f50, proposed at hub2.example.net): 2 changes, DANGER: member tap.example.net removed
*** Notice -- Network config version 1797779000000 adopted at merge (head 0b1c2d3e4f50): 2 changes
```

The head is the first 12 hex digits of the new chain entry (`STATS N`, `STATS netchain`); "proposed at" names the
member whose admin API accepted the config, and is left out when the server took the config without its event (from
a snapshot). The changes are counted as `ircd network diff` lists them, the version itself not counted (a network's
first config is compared with the start-up `network.toml`). A change the diff marks as dangerous (a member or the P10
border removed, the admin key or the network name changed) names the first of them and how many more, and goes to
`SNO_OLDSNO` (`+1`, IRCu's general operator notices) too; each operator gets it once. A server that refuses a config the others
apply (a bad signature, another admin key or network, an invalid config, proposed at a server that is not a member or
is excluded), or halts rather than adopt it, says so on `SNO_OLDSNO` with the reason: it is now out of step, see its
log. Posts the admin API refused (`409`, `412`) changed nothing and are not noticed, nor is a config that is not newer
than the running one. Notices go to operators only, never to a channel; the details are in [STATS](#stats).

Features beyond IRCu are off unless the signed config enables them for the whole network. The only
one so far is channel ban exceptions (`MODE #chan +e`, advertised as `EXCEPTS=e`). Enable it in the
`network.toml` you sign:

```toml
[features]
ban_exceptions = true
```

While it is off, `+e` is an unknown mode (`472`). Signing a config without it turns the feature
off again; existing exception entries are then kept but ignored.

The other switches of `[features]`: the IRCv3 extras `setname`, `bot_mode`, `monitor`,
`standard_replies` and `sts`, and `opmode`: the operator command `OPMODE` (global channels only; an
operator needs the `OPMODE` privilege with a network-wide scope). While `opmode` is off, `OPMODE` is an
unknown command (`421`); `CLEARMODE` is not affected.

The nick length is IRCu's: 12 bytes by default (`NICKLEN=12`, `MAXNICKLEN=15`). The signed config
sets it for the whole network, from 1 to 15; longer nicks are cut, as in IRCu:

```toml
[limits]
nicklen = 15
```

Nick jupes are IRCu's `Jupe { nick = "..."; }` blocks, but for the whole network: the signed config
lists nicks that no client may take. `NICK` to one answers `433` (`Nickname is already in use.`),
before and after registration and to operators too; the comparison is exact and case-insensitive
(no wildcards), as IRCu's. A user who already holds a nick when it is juped keeps it. `STATS J`
lists them (`222 J <nick>`). Give a comma-separated string or a list, at most 64 nicks of at most
15 bytes each:

```toml
[jupe]
nick = ["X", "W", "Undernet,Services"]
```

Signing a config without them (or with `nick = []`) frees the nicks again.
 `POST /network-config` answers `200`/`202` when the server accepted the
config, `409` with the reason when it refused it (`no majority` on the minority side of a split,
`not newer`, `bad signature`, ...) and `412` when the network's config changed since the one named in `If-Match`
(next section). The signature is the authorization; still keep the admin
listener on loopback or a private network and, with `admin_token` set, add
`-H "Authorization: Bearer $TOKEN"` to the `curl` call. A removed server cannot link again
with its old certificate. A new server joins once the config that adds it has been accepted (next section).

### Editing the running config: pull, edit, push

A local `network.toml` goes stale when another admin, or another machine, signs a config after it was written, for
example from the admin web UI. Signing the stale file would silently undo their change. The running network is the
source of truth: start from the config it runs and post with a precondition, so that a config changed in the
meantime is refused instead of overwritten. `ircd network edit` does it in one go:

```sh
ircd network edit --key admin.key --url http://127.0.0.1:8080 --token-file admin.token
```

It fetches the running config (`GET /network-config`), opens it as `network.toml` in `$VISUAL`, `$EDITOR` or `vi`,
and when you saved a change shows what it changes, with warnings (`ircd network diff`, below), asks, signs it with
the admin key as the next version and posts it with `If-Match` on the config you started from. Leaving the editor
without a change posts nothing. If the network's config changed while you edited, the member answers `412` and
nothing changes; the command shows what changed on the network and how your file differs from the new running
config (a change made there shows as undone by your file), and offers to reopen the editor with your file so you
can redo your edit on top of it. An edit that is not posted is kept in the history directory (`--out`).

To keep the file in a working directory or under version control, pull and push it instead:

```sh
ircd network pull --url http://127.0.0.1:8080 --token-file admin.token   # network.toml, network.base.json
$EDITOR network.toml
ircd network push --key admin.key --url http://127.0.0.1:8080 --token-file admin.token
```

`pull` writes the running config as `network.toml` and the answer as the base file `network.base.json`, which records
which config the file is (a `network.toml` that differs is first kept in the history directory). `push` signs the file
as the next version above the base, shows the diff with warnings, asks (`--yes` does not), and posts it with
`If-Match` on the base's head. On a `412` it prints what changed on the network since the base and the file against
the running config: pull again and redo the edit. After an applied push the base file records the new config.

After a post, both read the chain back (`GET /network-chain`) and name the outcome: applied; applied over a change it
had not seen (a config posted at another member at the same moment, which this one replaced: the change it undid is
shown, and the command exits non-zero); or overtaken (that other config came first and this one was not applied).

| Option (environment) | Meaning |
| --- | --- |
| `--key FILE` (`IRCU3_ADMIN_KEY`) | the network admin's secret key, default `./admin.key` (`push`, `edit`) |
| `--url URL` (`IRCU3_ADMIN_URL`) | a member's admin API, default `http://127.0.0.1:8080` (plain HTTP) |
| `--token-file FILE` (`IRCU3_ADMIN_TOKEN_FILE`) | the file holding `admin_token`; or the token itself in `IRCU3_ADMIN_TOKEN`. Never printed |
| `--ssh HOST` | reach the admin API through an SSH tunnel to `HOST`; `--url` is then as seen from `HOST` |
| `--base FILE` | the base file, default `./network.base.json` (`pull`, `push`; `push` uses it when it exists) |
| `--no-base` | `push` without a precondition from the base file |
| `--fetch` | `push`: sign against the running config fetched first, so the version is above it even when this machine's clock is behind; without a base file it becomes the base, and with no config yet the post is the network's first (`If-None-Match: *`) |
| `--copy DEST` | once accepted, copy the file with `scp` to `DEST` (e.g. `root@hub1:/etc/ircu3/network.toml`), so a member that starts from disk starts from it; repeatable (`push`, `edit`) |
| `--out DIR` | the history directory, default `./netconfig-history`: signed files, fetched configs, replaced and unposted files, named by time |
| `--dry-run` | sign, but do not post (`push`, `edit`) |
| `--yes`, `-y` | do not ask before posting (`push`, `edit`); `edit` then gives up on a `412` instead of reopening the editor |

Underneath, these are the steps below, which also work by hand:

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/network-config > base.json
ircd network export --out network.toml base.json      # the running config as network.toml
$EDITOR network.toml
ircd network diff base.json network.toml              # what the new config changes, with warnings
ircd network sign --key admin.key --current base.json --out next.json network.toml
curl -H 'content-type: application/json' -H "Authorization: Bearer $TOKEN" \
    -H "If-Match: \"$(python3 -c 'import json; print(json.load(open("base.json"))["head"])')\"" \
    --data-binary @next.json http://127.0.0.1:8080/network-config
```

`ircd network export` writes the config of a `GET /network-config` answer, of a chain's head (`GET /network-chain`, a
network cache; it must verify) or of a signed config as `network.toml` (`--json`: as the config's JSON). Signing the
export gives back exactly the same config, version and admin key aside (neither is in the file): every member with its
`votes`, every link, and each table that is not at its default, including `[quorum]` (`suspend_ms`, `floor_votes`).
Comments and layout of a hand-written file are not kept.

`ircd network diff <old> <new>` prints the changes field by field (`+` added, `-` removed, `~` changed), members by
name and links as unordered pairs, then warnings: `DANGER` for a removed member (its users are dropped), a changed
admin key or network name and a removed P10 border; `caution` for removed links, re-pinned members, features switched
on or off, a changed vote total, a role change and a moved P10 gateway. Each side is a JSON document as for export or a
`network.toml`, which takes the version and admin key of the other side; `--json` prints the diff as JSON.

### Registration checks

Registration checks are iauthd-c's `iauth_xquery` module built into every server: before a client
registers, its server asks a services server with the
registration data, and the answer lets the client in, refuses it or keeps it waiting. ccontrol's connection limits
(`CHECK`), dronescan and iauthd-c PR #2's `verify` services work unchanged. Like everything beyond IRCu they are
opt-in: without checks, registration is exactly as before. The checks are **network-wide**, in the `network.toml`
you sign, one `[[registration.check]]` per check:

```toml
[[registration.check]]
name = "limits"                    # for logs, STATS and disable_checks: a-z, 0-9, _ and -, at most 32
server = "services.testnet"        # the server asked: a P10 server behind the border (GNUWorld with ccontrol)
kind = "dronecheck"                # dronecheck | verify | custom
hold = "soft"                      # soft (default): the timeout releases it; hard: only a reply does
timeout_ms = 5000                  # default 5000, at most 60000
wait_for_sasl = true               # default: send after CAP END, so a SASL account is known
on_unreachable = "accept"          # default; "reject" refuses the client when the server cannot be asked

[[registration.check]]
name = "foo"
server = "foo.testnet"
kind = "custom"
query = "FOO {nick} {user} {ip} {host} {account|*} :{realname}"
```

- **Kinds.** `dronecheck` sends `CHECK <nick> <user> <ip> <host> [<certfp>] <account|*> :<realname>` (ccontrol's
  limits, dronescan), `verify` sends `VERIFY` with the same fields, `custom` sends its `query` template: `{nick}`,
  `{user}` (the ident registration gives the user), `{ip}`, `{host}` (the IP without a DNS name), `{account|*}` (the
  SASL account or `*`), `{certfp}` (the SHA-256 fingerprint of the client's TLS certificate, 64 lowercase hex digits,
  empty without one) and `{realname}`, which may only appear after the first ` :` (the trailing parameter); `{{`/`}}`
  are braces. Before the trailing parameter an empty field leaves no empty word (runs of spaces are one), so a
  client without a certificate is sent iauthd-c's query exactly, and the account is always the word before the
  realname. At most 16 checks, names unique; `ircd network sign` refuses anything else.
- **Replies** (iauthd-c's grammar): `OK` releases the check (`OK <text>` also tells the client
  `NOTICE AUTH :*** <text>`, except for `dronecheck`, where iauthd-c reads the text as an account stamp, which is
  ignored); `NO <reason>` refuses the client at once with ircu2's `ERROR :Closing Link: <nick> by <server>
  (<reason>)` (ccontrol: `NO Connection limit exceeded from <ip>…`); `MORE <text>` tells the client and keeps
  waiting (a `verify` check then holds until a reply, its timeout no longer releases it); `AGAIN <text>` tells the
  client. `NICK <nick>` (ircu2 PR #97's iauth `f`; only on a server with `[registration] forced_nick = true`,
  ignored elsewhere) forces the client's nick: it is cut and checked as a `NICK` is, then against the nick jupes and
  the nicks in use; the client is told `:<old> NICK :<nick>`, cannot change its nick until it registers, and
  registers with it; the check still waits for its `OK`. A forced nick that cannot be used (missing, not valid,
  juped or in use) is not applied and the client is told nothing: it keeps its nick (its own `NICK` is ignored from
  then on) and waits, and the check may send another `NICK`. The check holds registration, even after its `OK`,
  until a usable forced nick is applied or its timeout passes (a soft hold then registers the client with its own
  nick; a hard hold waits for the registration timeout). A forced nick another client takes before the client
  registers closes it with ircu2's `Overridden by other sign on`.
  Every check of a client goes out at once; any `NO` refuses it; it registers when every check is released,
  or timed out for a soft hold. A hard hold waits at most until the registration timeout closes the connection. A
  client that leaves while a check is out makes its server send `DISCONNECT` (iauthd-c PR #2).
- **Transport.** The server is a P10 server linked behind the border, or a **service member** of the mesh
  (its member name or client-visible name; [Service members](#service-members)). A P10 server: the border asks it
  with `XQ <server> iauth:<token> :<query>` and takes its `XR` only from that server; other servers send their checks
  to the border over the mesh. A service member: every server sends it the check directly as a mesh query and takes
  replies only from it, while its grant holds `query.answer`. A server that is not linked, no border, a border or a
  service that cannot be reached (the other side of a split): the check is unreachable, and `on_unreachable` decides
  (ircu2's unlinked dronecheck accepts). S-line verdicts take the same route to the spam filter. Pending checks
  survive a hot reload.
- **Service members answering P10 servers' checks.** A service member that a check names (holding `query.answer`)
  also answers the checks of ircu2 servers behind the P10 gateway whose iauthd sends them to it (iauthd-c's
  `iauth_xquery` configured with the member's server name): the gateway relays ircu2's `XQ <member> iauth:<routing>
  :<query>` to it as an ordinary check, the line unchanged, and its replies back as `XR`, so the service answers both
  with the same code. The service hears that such a check is over (`CheckDone`) when iauthd sends `DISCONNECT`
  (`disconnect` set: the client left before registering), when the client registers on the ircu2 server (matched by
  the IP and nick of a `CHECK`/`VERIFY` line), when that server leaves the P10 side, or after 10 minutes without a
  reply. A target that may not answer (no service member, no `query.answer`, named by no check) or cannot be
  reached gets ircu2's `402 * :Server has disconnected` at once ([gateway.md](gateway.md)).
- **A node may switch a check off** for its own clients, never add or change one, in its `node.toml` (reloaded by
  `REHASH`):

  ```toml
  [registration]
  disable_checks = ["limits"]
  # forced_nick = false              # true: honour the checks' NICK replies (see Replies)
  ```

  A name the signed config does not have is a warning at start and at `REHASH`, not an error.
- **`STATS b`** (operators; ircu2's `STATS iauth` answers the same) lists each check with its counters, as
  iauthd-c's `iauth_xquery` stats: `249 <nick> :<flag><name> <server> <kind> <sent> <ok> <no> <more> <again>
  <timeout> <unreachable> <disabled>`, `-` and `(disabled)` for a check this server disables (`disabled` counts the
  clients it skipped).
- **Compatibility.** A config with checks is refused by builds before them (a new form of the config extension), and
  cservice-api's chain verifier (`internal/irc/netchain`) does not read `registration_checks` yet: while cservice-api
  follows the chain (`irc.network_chain`), update it before signing a config with checks, or it keeps the last
  verified pins.

### S-lines (the spam filter)

S-lines are ircu2's spam filter (`sline.c`): regular expressions over message text, set by the network's spam filter
and matched on the sender's own server. They are off unless the
`network.toml` you sign has an `[sline]` table, as ircu2's are off without netconf `sline.server`:

```toml
[sline]
hold_timeout = 60                    # seconds a held message waits for the verdict (default 60, 1 to 3600)
hold_timeout_block = true            # no verdict in time: block (default), or false: deliver
```

The spam filter is the service member whose `[[service]]` grant holds the `sline` scope (below); at most one member
may hold it, and `ircd network sign` refuses a config where two do. There is no per-server switch: the signed table
is the only one.

- **Who sets them.** Only the spam filter, as an act of its server (`ServiceAct::Sline`: the pattern, `+`/`-`, an
  absolute expiry in Unix seconds or 0, the types); there is no operator `SLINE` command. They are replicated network
  state: every node has the same S-lines, and they stay when the spam filter splits away or stops. A later act on a
  pattern replaces it when something changed, as ircu2's `lastmod` rule. Types: `P` private messages, `C` channel
  messages, `L` part reasons, `Q` quit reasons, `A` all. There is no P10 spam filter: an `SL` from the P10 side is
  ignored and counted (`STATS s`, `P10 S-lines Ignored`, on the border).
- **What they do.** Operators are exempt. A PRIVMSG, NOTICE or TAGMSG to a user (`P`), or to a channel, WALLCHOPS or
  WALLVOICES (`C`) that an active S-line matches is held, and the sender's server asks the spam filter by a directed
  mesh query (the same route as registration checks): the sender, the target and only the regex captures (groups
  1-15, or the whole match without groups), never the whole text. `YES` delivers the message (`301` then for an away
  user, never for a NOTICE: no automatic replies), `NO` drops it with `401 <nick>` or `404 <#channel>`. No verdict
  within `hold_timeout` blocks it the same way while `hold_timeout_block` is set, else delivers it. A matching part
  reason is dropped, a matching quit reason becomes `Signed off` for a user on a channel; neither asks the spam
  filter.
- **When the spam filter is away** (no member holds `sline`, it is on the other side of a split, or it refuses the
  query), a matching message is delivered at once, as ircu2 delivers when the spam filter is not linked. There is no
  limit on the number of held messages or of S-lines, as in ircu2. Held messages survive a hot reload.
- **Regular expressions.** ircu2 uses POSIX extended regular expressions (`regcomp`); ircu3 runs them on the Rust
  `regex` engine, bytes and case-sensitive, rewriting bracket expressions to POSIX's reading. Usual patterns match
  the same messages; captures may differ where an alternation can match several ways (POSIX takes the longest).
  Back-references, `(?…)` groups and `[[=x=]]`/`[[.x.]]` are refused. A pattern this server cannot compile is
  inactive here: the `adding SLINE` notice shows its type as `I`, and a second notice says why
  (`crates/irc/src/sline.rs` lists every difference).
- **Notices** (`+s` with the G-line mask, `SNO_GLINE`): ircu2's `<server> adding SLINE for pattern "<pattern>"
  (<types>) expiring at <expire>` and `<server> <activating|deactivating|updating> SLINE for pattern …`, `<server>`
  being the spam filter's name.
- **`STATS s`** (operators unless `HIS_STATS_s` is off), as ircu2: `240 <nick> <lastmod> <expire> <hits> <types>
  :<pattern>` per active S-line, then `240 <nick> S :S-line enabled: yes|no`, the spam filter (its member name, or
  `none`) and hold settings, and the counters (`S-line Hits`, `Messages Held`, `Released`, `Blocked`, `XREPLY
  Accepted`, `XREPLY Rejected`, `Timeout Expired`) and ircu3's `Messages On Hold` (and, on the border, `P10 S-lines
  Ignored`).
- **Compatibility.** The `[sline]` table holds `hold_timeout` and `hold_timeout_block` only; a table with a `server`
  key (an earlier form) is refused. Builds before this form refuse such a config, and cservice-api's chain verifier
  must encode the table the same way (the netchain vectors have `sline*` and `services-sline*` cases) before you sign
  one while cservice-api follows the chain.

### Service members

A service (X, ccontrol, dronescan …) written in Rust on `ircu3-service` (`crates/service/README.md`) joins the mesh as
a **service member** (docs/design/service-members.md): a full replica with **zero votes**, never counted for quorum or
rules activation, never a P10 border, taking no clients (no client listener; never suggested to Hydra clients). It
dials its hubs; nobody dials it. What it may do is its grant in the signed config. Like everything beyond IRCu it is
opt-in: a config without service members is unchanged (same bytes, same signature).

```toml
[[member]]
name = "x.undernet.org"     # its TLS certificate's SAN, as any member
id = 900
role = "service"            # votes 0; no address, no client_address
cert_sha256 = "<64 hex digits>"

[[link]]                    # to hubs only
a = "x.undernet.org"
b = "hub1.undernet.org"

[[service]]                 # exactly one per service member
member = "x.undernet.org"
scopes = ["pseudo", "channel.mode", "channel.register", "channel.kick", "channel.topic", "account.set",
          "query.answer", "sasl.answer"]
nicks = ["X"]               # nicks its pseudo-users may take: globs, case-insensitive; default none
max_pseudo_users = 4        # default 4, at most 4096
umodes = "ik"               # user modes its pseudo-users may carry (of "oiwdkgRxIc"; k = channel service,
                            # o = shown as an operator, with no privilege)
gline_max_ms = 0            # longest G-line it may set; 0 = 7 days (IRCu's maximum)
oper_classes = ["oper"]     # the classes its OPMODE +o may grant (classes of [oper_class.*]), the first the
                            # default; required with user.opmode on rules 1
```

- **Scopes**: `pseudo`, `channel.mode`, `channel.opmode`, `channel.clearmode`, `channel.kick`, `channel.topic`,
  `channel.invite`, `channel.register`, `account.set`, `user.mode`, `user.opmode`, `user.kill`, `gline`, `jupe`,
  `broadcast`, `wallops`, `server.notice`, `query.answer`, `sasl.answer`, `sline`, `channel.join`, `channel.burst`,
  `channel.burst.ts`, `query.xquery`, `account.lookup` (what each allows: service-members.md §2).
  Without a scope a pseudo-user is an ordinary user under IRCu's rules. A service may also act and speak as its
  server, with no pseudo-user: `MODE`/`OPMODE`/`CLEARMODE`, `KICK`, `TOPIC`, `INVITE` (its channel scopes), `KILL`
  (`user.kill`), G-lines of every mask form and their deactivation (`gline`), jupes (`jupe`), accounts
  (`account.set`), user modes (`user.mode`), user `OPMODE +o/-o/+x` (`user.opmode`), S-lines (`sline`), `WALLOPS` (`wallops`) and notices to users and
  channels (`server.notice`). Clients see these from a server name, as IRCu shows a server's (under the default
  `[his]` settings the hidden server name for modes, kicks, topics and kills). The same acts may name one of its
  pseudo-users as their source instead, as GNUWorld's do over P10: clients then see them from `Nick!user@host` (a
  KILL as `Killed (Nick (<reason>))`, the G-line's setter is the nick), the P10 side from its numnick; the authority
  is still the scope, never the pseudo-user's operator status. An unknown scope name is refused by `ircd network
  sign`, and so is a second member holding `sline`.
- **Joining channels** (`channel.join`): the service's pseudo-users join past bans, `+i`, `+k`, `+l`, `+r` and `+Z`,
  as ircu2 never checks a services server's `JOIN`. With or without it, a pseudo-user that creates a channel gets op,
  as a client's `CREATE` does (ircu2's `C`); joining a channel that exists gives no op, as for any user: a burst
  join (below) or `MODE`/`OPMODE` gives it then.
- **Burst joins** (`channel.burst`, GNUWorld's `xServer::JoinChannel`): a pseudo-user joins a channel as one member
  of an ircu2 `BURST`, with op or voice and modes. A missing channel is created at the given TS (none: now) with
  exactly those modes; an existing one keeps its TS (a newer TS given is the channel's, as GNUWorld bursts it) and
  the modes are added, so a service can join an existing channel opped. A TS older than the channel's also needs
  `channel.burst.ts`: the channel takes it and its modes, bans, topic and every member's op and voice are wiped first,
  as an older `BURST` does; with `+i`, `+k` (another key), `+r` or `+Z` among the modes it also kicks the members
  those would not have let in, as Net Riders (`KICK #c nick :Net Rider` from the server). The mesh kicks its own
  users and the P10 side's servers kick theirs, as each ircu2 server does. Clients see the `JOIN` and then a server
  `MODE`, as for a netjoin. Over P10 it is part of the service server's burst while that is on its way, else the
  pseudo-user's `J` and a `MODE` from the service's server (an older TS: a `BURST` from it).
- **XQUERY** (`query.xquery`): the service sends ircu2's `XQUERY` to a P10 server (relayed by the P10 border as an
  `XQ` from the service's P10 server, e.g. GNUWorld's `ISUSER` to mod.cservice) or to another service member, and
  receives its `XREPLY` lines. Answering an `XQUERY` needs no scope.
- **Account lookups** (`account.lookup`): the service asks the network's policy backend (cservice-api, `GET
  /irc/v1/account/{name}`) for an account's name and id, through a linked member with a `[policy]` table. Without
  such a member linked the answer is "unavailable".
- **Pseudo-users shown as operators** (`o` in `umodes`): the service introduces them `+o`, one event per
  pseudo-user, and every server shows them as operators (`WHOIS` `313`, `WHO` `*`, `LUSERS`, `+o` over P10). That is
  all `+o` is for them: they have no operator class and no privilege; what they may do is the grant's scopes.
- **Operator grants** (`user.opmode`, GNUWorld `mod.ccontrol`'s remote oper): the service's server sends ircu2's
  user `OPMODE <nick> +o`, and the user becomes an operator of a class of the grant's `oper_classes`, network-wide,
  on whichever server it is connected (Hydra sessions included). `oper_classes = ["oper", "admin", ...]` lists the
  classes the service may give, the first the default; each act names one or takes the default, so a service can
  give each user the class of its level. Its privileges and scope are the class's; `WHOIS` shows `313`; the user
  sees `MODE <nick> +o…`, `381` and the class notice, and operators see `… is now operator`, as for a uworld server's
  `OPMODE` over P10. A second `+o` of the same service with another class re-classes the grant it gave (no message
  to the user; the privileges change at once). A user whose operator grant came from `OPER`, a services login or
  another service keeps it. The grant is **not** removed
  at logout or an account change (like an account backend's login grant): the service sends `-o` (the user sees
  `:<server> MODE <nick> :-o`), and it ends at `QUIT`, `KILL` or the user's own `MODE <nick> -o`. `+x` hides the
  host of a logged-in user. Refused for P10 users, the service's own pseudo-users and a class the grant does not
  list. `ircd network sign` refuses an `oper_classes` entry that is not a class of the config, a class listed twice
  and more than 32 entries. From rules 2 the list may be empty with `user.opmode`: the service may then set `+x` and
  send `-o`, and its `+o` is refused (`service: operator class not granted`). A network still on rules 1 refuses a
  config with such a grant (`service with the user.opmode scope has no oper_classes`); `ircd network sign` checks
  at the highest rules version the build runs, so the refusal comes when the config is posted.
- **Checked everywhere**: every server checks a service's events against the grant of the config in force at that
  point and refuses the same ones (counted: `service_refused` in the node counters); the service's own node refuses
  them at once with the reason. Narrowing a grant takes effect from that config on; pseudo-users that no longer fit
  stay.
- **One process, several modules**: a service process is one member; its grant is the union of what its modules
  need.
- **Its pseudo-users** are users of its server: when it splits away or dies they quit on the other side (an IRCu
  services split); when it comes back it re-introduces them. Messages to them, including `nick@<service name>`, reach
  it. A message to `name@<service name>` where `name` is no pseudo-user goes to the service too, which says whether
  the name exists (`401` if not, `402` if the service cannot be asked), as ircu2 routes `nick@server` to stealth
  modules. Registration checks and SASL can be sent to it (above).
- **Running it**: not on the ircd (a `node.toml` naming a service member does not load), but on `ircu3-service` with
  its `service.toml` (name, id, network config, certificate and key, the admin key, `[[peer]]` hub addresses; see [`examples/service.toml`](../examples/service.toml)).
  Like a new server, a service can join without a copy of `network.toml`: leave `network_config` out and name a
  `[[seed]]`, as in [Joining a new server](#joining-a-new-server); the member must be signed in with role `service`
  first.
  Upgrade services before the hubs when a new rules version is released: a service never holds activation back and
  halts on a version it does not support.
- **Compatibility**: builds before service members refuse a config with them; cservice-api's chain verifier needs the
  `services` field and the `service` role (netchain vectors `services*.json`) before it follows such a chain. The
  scope bits are append-only: `channel.invite` is bit 17, `sline` bit 18, `user.opmode` bit 19, `channel.join`
  bit 20, `channel.burst` bit 21, `channel.burst.ts` bit 22, `query.xquery` bit 23 and `account.lookup` bit 24. The
  grant's
  `oper_classes` is its last field, a list of class names (the netchain vectors `services-opmode*.json` cover it); a
  verifier without it refuses every config with service members.

### Verifying a chain; cservice-api's member pins

`ircd network verify` checks a signed config chain offline against the admin public key, the network's only trust
anchor, and prints what it verified; it exits non-zero (and prints nothing on stdout) when anything does not verify:
a chain rooted at another key, an altered config or signature, a missing or reordered entry, a forged merge, or an
empty chain. It takes the output of `GET /network-chain`, a node's `network_cache` file, or one signed config
(`ircd network sign` output, which verifies only as the network's first config); `-` reads stdin.

```sh
curl -s -H "Authorization: Bearer $CHAIN_TOKEN" http://10.0.0.1:8080/network-chain > chain.json
ircd network verify --admin-key <public key> chain.json
# verified: network undernet.org rooted at admin key 3b6a…
# head: version 7, entry 9f2c…; chain entries: 7 (7 signed, 0 merged)
# next config must be signed by admin key 3b6a…
# members: 2 (total votes 2)
#   hub1.undernet.org id 1 hub votes 1 cert_sha256 ab01… (client name hub1.undernet.org)
#   leaf1.undernet.org id 101 leaf votes 0 key_sha256 9d82…,c4e1… (client name leaf1.undernet.org)
#   ...
ircd network verify --admin-key <public key> --member-pins yaml chain.json > member-pins.yml
```

With `--member-pins yaml` (or `json`) stdout is exactly cservice-api's `irc.member_pins` block for the members of
the verified head config (the summary goes to stderr), one `{name, cert_sha256, key_sha256}` per member in member id
order, `name` the member's signed name; each pin kind is one string, a list when the member has several, and left out
when it has none:

```yaml
irc:
  member_pins:
    - name: "hub1.undernet.org"
      cert_sha256: "ab01…"
    - name: "leaf1.undernet.org"
      key_sha256:
        - "9d82…"
        - "c4e1…"
```

Merge it into cservice-api's config (it replaces the hand-written pins). A config in which two members share a pin is
refused, as cservice-api refuses duplicate pins.

**cservice-api can follow the chain itself** instead of static pins: give it the admin public key
(`irc.network_admin_key`), one or more members' `GET /network-chain` URLs (`irc.network_chain.urls`, by IP address:
the admin API refuses any other `Host`) and the `network_chain_token` (`irc.network_chain.token`); cservice-api's
README, "Member pins". It verifies the chain exactly as `ircd network verify` does (a Go port of
`verify_chain_rooted`, checked against vectors generated by `crates/host/src/netverify/vectors.rs`,
`crates/host/testdata/netchain/`), pins the members of the verified head, refetches every
`irc.network_chain.refresh_seconds` (default 300) and so drops a removed member's certificate at the next fetch. It
accepts no member before a chain has verified (so the network needs a signed config first), keeps the last verified
pins when a fetch or a verification fails, and never takes a lower head version, another head of the same version or
another network's chain.

**Trust model.** Where the chain comes from does not matter: `GET /network-chain`, a copy, a file are untrusted
transport. A node (or a man in the middle) can withhold a newer config or serve an older one, but it cannot make a
chain verify that the admin did not sign: every config is checked against its parent's admin key back to a root
signed by the key given with `--admin-key`, which must come from a trusted place (the admin, or `network_admin_key`
of a node.toml you control), never from the chain. A signed config carries no expiry, so a stale chain still
verifies: compare the head version with what you expect, or fetch from more than one member.

### Joining a new server

A new server does not need a copy of `network.toml`: it can fetch the signed config from a running member (a
*seed*) and verify it against the admin key. Design and security argument: [seed-bootstrap.md](design/seed-bootstrap.md).

1. Make the new server's mesh certificate and take its pin (`ircd pin leaf9.crt`; see
   [Pinning a member's certificate or key](#pinning-a-members-certificate-or-key)).
2. Add it to `network.toml` (a `[[member]]` with that `key_sha256` or `cert_sha256`, and its `[[link]]`s), sign the next version and
   post it to any server (`ircd network sign ...`, `POST /network-config`, as above). The hubs pin its certificate as
   soon as they adopt the config.
3. On the new server, write a `node.toml` **without** `network_config`, with the admin public key and one or more
   seeds (any members, usually its uplink hubs):

   ```toml
   server_name = "leaf9"
   server_id = 109
   mesh_listen = "0.0.0.0:7000"
   cert = "/etc/ircu3/certs/leaf9.crt"
   key = "/etc/ircu3/certs/leaf9.key"
   network_admin_key = "<the admin public key>"
   network_cache = "/var/lib/ircu3/network-cache.json"   # default: network-cache.json next to node.toml

   [[seed]]
   address = "hub1.example.net:7000"
   # name = "hub1"                                        # optional: the member this seed must be

   [[seed]]
   address = "hub2.example.net:7000"
   ```

4. Start it. With no cache yet, ircd connects to each seed on the mesh port (mutual TLS with its own certificate; the
   seed answers only members), fetches the signed config chain and checks that every signature verifies under
   `network_admin_key`, that the config lists this server with its id and certificate, and that the seed's
   certificate is a member's pin in that config. A seed that fails any check is abandoned. Until a seed answers (the
   config may not be signed yet) it retries every few seconds, logging why (`bootstrap: seed …: …`).
5. The verified config is written to `network_cache` (the directory must be writable by ircd) and the server starts
   from it. Each seed that was verified becomes a dial target: the new server dials its seeds that are its link
   neighbours, so **no `[[peer]]` for it is needed on the hubs** (they accept it as a member and link neighbour of the
   signed config). It then joins as any server does and follows the signed config; the cache is rewritten when a
   newer config arrives.

Later starts (and `REHASH`, and hot reloads) use the cache and contact no seed, so a restart works while the seeds
are down. If the cache no longer verifies (another admin key, or the server was removed from the network) ircd refuses
to start and names the file; delete it to bootstrap from a seed again. `[[seed]]` and `network_cache` are refused next
to `network_config`. A seed added later without `name` is dialled only once the cache knows which member it is.

The previous method still works: copy the current `network.toml` (listing the new server) next to its `node.toml`,
set `network_config`, start it, and give the hubs a `[[peer]]` for it (or give the new server `[[peer]]` entries for
its hubs).

## Network admin UI (`ircu3-admin`)

`ircu3-admin` is an optional web UI for the people who run the network. It runs next to one hub and talks to that
hub's admin API only (`GET /summary?brief=true` every second, `GET /network-config` when the config changes, `GET
/network-chain` and `POST /network-config` for the config editor, `GET /lookup/*` when someone searches): everything it knows about the other members comes over the mesh,
through the beacon digests the hub hears. It never contacts another member. It shows the mesh, edits, signs and applies
the signed network config, shows the config's history, and keeps an audit log. It is a separate binary: a network that
does not install it does not run it.

### Install

```sh
cargo build --release -p ircu3-admin
sudo install -m 0755 target/release/ircu3-admin /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ircu3-admin
sudo install -d -m 0750 -o root -g ircu3-admin /etc/ircu3-admin
# The hub's admin_token (node.toml), readable by ircu3-admin only.
sudo install -m 0600 -o ircu3-admin -g ircu3-admin /dev/null /etc/ircu3-admin/hub.token
sudoedit /etc/ircu3-admin/hub.token
sudo install -m 0640 -o root -g ircu3-admin examples/admin.toml /etc/ircu3-admin/admin.toml
sudo install -m 0644 contrib/systemd/ircu3-admin.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now ircu3-admin
```

Run it on the hub's host, as its own user (not `ircu3`): it holds the hub's admin token and, to sign configs, the
network admin key. To let it sign, copy the key file (`ircd network keygen`) to `/etc/ircu3-admin/admin.key`, owned by
`ircu3-admin`, mode 0600, and set `network_admin_key`. Then open `http://127.0.0.1:8091/` through an SSH tunnel
(`ssh -L 8091:127.0.0.1:8091 hub1.example.net`).

### `admin.toml`

| Key | Default | |
| --- | --- | --- |
| `listen` | `127.0.0.1:8091` | Address and port of the UI. Anything but a loopback address needs `tls_cert` and `tls_key`. |
| `tls_cert`, `tls_key` | none | PEM certificate chain and private key (mode 0600) to serve HTTPS. Cookies then get `Secure`. |
| `public_name` | none | Host names the UI may be reached by besides IP addresses and `localhost` (a list); every other `Host` is refused. |
| `hub_url` | required | The hub's admin API, e.g. `http://127.0.0.1:8080`. Must be a loopback address unless `allow_remote_hub = true`, and an IP address in any case (the admin API refuses host names). |
| `hub_token_file` | none | A file holding the hub's `admin_token` (mode 0600), sent as `Authorization: Bearer`. |
| `network_admin_key` | none | The network admin key file (mode 0600), read for each "Sign and apply". Never sent to the browser or the hub. Without it (or when it cannot be read) ircu3-admin is read-only: the mesh, the config and its history are shown and nothing can be changed. When its public key is not the running config's `admin_key`, drafts and reviews work and apply is disabled. |
| `audit_log` | none | The audit log, JSON lines, appended (mode 0600). Without it nothing is recorded. |
| `layout_file` | none | Where each user's map positions are kept (JSON). Without it they last until a restart. |
| `read_only` | `false` | Nothing may be changed through the UI. |
| `session_idle_minutes` | `30` | A session ends after this long without a request, and after 12 hours in any case. |
| `[[user]]` | none | `name`, `password` (an argon2id hash) and `role` (`admin` or `viewer`), one table per person. |

Without any `[[user]]` there is no sign-in and every browser that reaches the listener gets in: `ircu3-admin` accepts
that only with a loopback `listen` and `read_only = true`. [examples/admin.toml](../examples/admin.toml) has every key.

### Users

```sh
ircu3-admin hash-password          # asks for the password twice (not echoed); prints $argon2id$...
```

The hash goes into a `[[user]]` table; restart `ircu3-admin` to load it. A **viewer** sees everything the UI shows
(which includes every nick and channel on the network) and can read the running config and its history. An **admin**
also sees the audit log and the user list, and edits, signs and applies the network config (unless `read_only`).
Every sign-in, failed sign-in and sign-out is recorded in `audit_log` with the user name and the client's address, and
so is every config change (see [Editing the network config](#editing-the-network-config)).

### Security model

- The UI listens on loopback by default. Reaching it from elsewhere takes TLS (`tls_cert`, `tls_key`); an SSH tunnel
  to a loopback listener is the recommended way. A signed-in admin can have the network config signed, so treat the UI
  like the network admin key.
- Sign-in checks argon2id hashes; after 5 failed attempts from one address in a minute that address gets `429` for
  the rest of the minute. An unknown name takes as long to refuse as a wrong password.
- The session is a random 256-bit cookie (`ircu3_admin`, `HttpOnly`, `SameSite=Strict`, `Secure` under TLS), kept in
  memory only: a restart signs everyone out.
- Every request that changes something (`POST`) needs `Content-Type: application/json`, the session's CSRF token in
  `X-CSRF-Token`, and, when the browser sends one, an `Origin` equal to the page's own; `Sec-Fetch-Site: cross-site`
  is refused. Every request's `Host` must be an IP address, `localhost` or a `public_name` (against DNS rebinding).
- The pages are plain HTML, CSS and JavaScript modules compiled into the binary, served with a strict content security
  policy (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`), `X-Content-Type-Options:
  nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on the API. They load nothing from elsewhere.
- The hub's admin token stays on the server side; the browser only ever talks to `ircu3-admin`.

### The mesh map

The main page draws every member and every link as the hub hears them, refreshed every second. Members can be
dragged; the positions are saved per user. A link is

- **up** (green) when both ends report it established;
- **broken** (red, moving dashes) when both ends are up, reachable from the hub, but neither reports the link: for
  example hub2 cannot reach hub3 while both are reachable through hub1. This is the state that needs an operator;
- **one end only** (amber dots) when one end reports it established and the other does not (yet);
- **to a down member** (grey dashes) when an end is not reachable from the hub.

A link that is not up carries a label with its state and for how long. Each end has its reasons where the data has
them: an end the hub does not hear ("no beacon for 3 min", "never heard"), a TLS link waiting for its Hello, and for the
hold-downs (`held down by SQUIT, 4 min left`, flap damping) and failing dials with the error
(`dial failing: connect: Connection refused (37 attempts)`): for the hub's own end from its summary, for other members
from the link reports in their beacons. A member whose link reports the hub has not heard yet gets "not in its link
report". "For how long" comes from that
evidence where there is some (the last beacon, the first failed dial, when an end established or lost the link) and
otherwise from when `ircu3-admin` saw the state change ("at least", when the state was already there at its start).

A member the hub does not reach over a link of its own but hears through others is shown as reachable "through
others", with the members it is linked to. The tiles count the members (reachable, direct, through others, down), the
configured links (up, broken, one end only, to down members, and links up that the config does not list), the majority
(reachable votes against the votes needed), whether every reachable member holds the same state, and the P10 border
(the gateway and whether it is reachable). The side panel shows the open problems, or the selected member (id, role,
votes, address, users, last beacon, state, its links with their states and reasons) or link (both ends). Below are a
members table and a links table. The Diagnostics page looks up users (by nick or `nick!user@host` mask) and channels
(by name or mask) a page at a time, shows a user's details or a channel and its members when clicked, and shows the
disagreements between servers and every server's beacon report. It lists no users or channels until something is
typed: a large network is never loaded whole. Admins see users' real hosts and IP addresses; viewers see the host
other users see, and their masks match only that.

The browser's JSON API: `GET /api/map` (the map and the poll status), `GET /api/mesh` (the diagnostics view),
`GET /api/lookup/users`, `/api/lookup/channels` and `/api/lookup/channel` (the hub's lookups, at most 5 a second per
session; `real_host` and `ip` only for admins),
`GET`/`POST /api/layout`, `GET /api/session`, `POST /api/login`, `POST /api/logout`, for admins `GET /api/audit`
and `GET /api/users`, and the editor's `/api/network/*` (below).

### Editing the network config

**Drafts.** Edit config starts a draft from the config the hub runs: ircu3-admin records the chain head it started
from (the `ETag` of `GET /network-config`) and keeps the draft in memory, one per user (a restart drops it). The page
has a tab for every table of `network.toml`: Members, Links, Operator classes, Features, Settings, Limits, P10,
Services, Quorum, Registration checks, Nick jupes, S-lines and Network. Keyed sections list their entries with what the
draft did to each (added, changed, removed, unchanged), with Edit, Remove and Undo (back to the base's entry); the
others show their values with an Edit form. Adding a member can link it to members at once; on the Links tab a drag
from one member to another proposes a link, and clicking a link removes it. Removing a member removes its links and
its service grant with it; renaming one renames it in links, grants, checks, class scopes and the P10 gateway. The
`admin_key` is shown read-only: rotate it with the CLI. Every section can be shown as TOML and copied.

Every change is checked by ircu3-admin with the parser of `ircd network sign`, so the UI accepts what the CLI accepts
and refuses with its message (an unknown field, a wrong type, a privilege that does not exist, a class scoped to no
member, a link to no member). What only a signature would refuse (`NetConfig::check`: a pin that is not 64 hex digits,
a nick length out of range, a service member without a grant) is shown as a red banner and blocks the apply, not the
edit, so that changes that only make sense together can be made one after the other. Undo takes back the latest
change, then the one before (up to 100); Discard draft drops the draft.

**Paste.** The Paste box takes any `network.toml` tables: the `[[service]]` grant (with its `[[registration.check]]`)
that `rustworld grant` prints, a `[[member]]` with its `[[link]]`s, an `[oper_class.<name>]`, `[settings]`. Check says
what the paste does; Merge into draft merges it:

- a `[[member]]` is added; one whose id or name a member has already is refused, unless Replace existing members is
  ticked (then it replaces the member with both that id and that name);
- a `[[link]]` is added (one that is there already changes nothing);
- a `[[service]]` grant, a `[[registration.check]]` or an `[oper_class.<name>]` is added, or replaces the grant of the
  same member or the check or class of the same name;
- in `[features]`, `[limits]`, `[quorum]`, `[settings]`, `[p10]`, `[sline]` and `[network]` each field given replaces
  that field; `[jupe]` replaces the nick jupes.

Syntax and shape errors name their line in the pasted text. Nothing is merged unless all of it can be.

**Review and apply.** The side panel shows the field-by-field diff from the draft's base (the same as
`ircd network diff`) with its warnings. A danger warning (a member removed, the network renamed, the P10 border removed,
the admin key changed) needs the "I have read the danger warnings" box ticked. Sign and apply
(admins only) signs the draft with the network admin key as the version `ircd network sign --current` would give it
(the signing time, above the base's version) and posts it to the hub with `If-Match: "<base head>"`. Then:

- **Applied**: the hub's chain has the new entry on top of the draft's base. The page says how many members
  confirmed it: those whose beacons show they applied every event the hub had once the config took effect.
- **Not applied, the config changed** (`412`): another config was applied since the draft started. The page shows
  the three-way diff: what changed on the network since the draft's base, and what the draft changes. Rebase the draft
  re-applies the draft's changes onto the running config, entry by entry and field by field; where both changed the
  same thing differently, the draft keeps its value and the conflict is listed. Review and apply again.
- **Applied over a change you had not seen**: a config posted at another member at the same moment was applied
  first, and ours on top of it, overwriting its changes. The page lists what was overwritten and loads those changes
  into a new draft on the new head, to review and apply again.
- **Overtaken**: that other config came first and ours was refused as not newer. Rebase the draft and apply again.
- **Refused** (`409`): the network refused it (no majority, ...), with the reason.

Apply is disabled, with a banner saying why, for viewers, with `read_only`, without `network_admin_key`, when the key
file cannot be read, and when its public key is not the running config's `admin_key` (after a key rotation by the CLI,
for instance). Drafts, the paste and the review work all the same.

The audit log records every draft start, edit, paste, undo, rebase and discard (with what it did), every signature
(with the version) and every apply with its outcome (`applied`, `applied_over_unseen`, `overtaken`, `pending`,
`stale`, `refused`), each with the user, the draft's base head and, for an apply, the new head. The Audit log page lists
them.

### History

The History page lists the config chain the hub holds, newest first: each entry's version (with the signing time it
stands for), its id, whether the admin signed it or it is the merge of split sides (recomputed by every node), its
parent, and how many servers were on the side that applied it. Pick any two entries to see the field-by-field diff
between their configs; export any version as `network.toml` (comments are not kept); admins can load any version as a
new draft, to revert to it by signing it as the next version.

The editor's JSON API: `GET /api/network/editor`, `POST /api/network/draft/{start,edit,undo,discard,paste,rebase}`,
`GET /api/network/review`, `POST /api/network/apply`, `GET /api/network/chain`,
`GET /api/network/chain/diff?from=<id>&to=<id>` and `GET /api/network/chain/<id>/toml`.

## Hot reload

`ircd upgrade` replaces the running `ircd` with a new binary without dropping a client or a mesh link: clients and
peers see no QUIT, no reconnect and no lost line, and the node keeps its incarnation. Install the new binary (over
the old path, or elsewhere and point `[upgrade] binary` at it), then:

```sh
ircd upgrade --config /etc/ircu3/node.toml
# upgrade 1765531234567-812-1 succeeded: pid 812 -> 9431 (ircd 0.1.0), frozen 4 ms
```

The command asks the admin API that `node.toml` names (`admin_listen`, `admin_token`) with `POST /upgrade` and
polls `GET /upgrade/status` until the outcome (`--timeout <seconds>`, default 60). `kill -USR2 <pid>` starts an
upgrade too, without waiting; `GET /upgrade/status` reports it (`state`: `idle`, `running`, `succeeded` or
`failed`, with `phase`, `error`, the answering `pid`, its `build` id and `version` string, and `last_upgrade` with its
`freeze_ms`).

The running process starts the new one with the same arguments and hands it the server's state, every listener
and every connection over a socketpair: the new process loads `node.toml` and its certificates afresh (like a
REHASH), so a config change rides along, but the server id, server name and network name must not change. The
old process stops accepting for at most `drain_ms` while client TLS handshakes finish, freezes every connection
(at most `max_freeze_ms`, 500 ms by default, until the new process is ready), and exits once the new one has
taken over. Anything that goes wrong before that (the new binary does not start, cannot read the state, declines,
crashes, or is not ready in time) rolls the upgrade back: the new process is killed and the old one carries on as
if nothing happened; `ircd upgrade` exits non-zero with the reason. A new config whose `max_rules_version` is
below the rules version the network runs is always refused; one below the version this server advertised is
refused unless `--allow-rules-downgrade` (or `[upgrade] allow_rules_downgrade = true`) allows it.

Operators see every completed hot reload as a server notice under the network mask (`SNO_NETWORK`, which `OPER`
sets): `*** Notice -- <server> hot reloaded (<build>, frozen <n> ms)`, on every server; `reload_notices = false` in a
server's `node.toml` hides them there. When a rollout activates a new rules version every server says
`*** Notice -- Network rules version <n> activated` under the same mask.

Requirements: TLS connections cross the upgrade as kernel TLS (`[upgrade] enabled`, Linux, see "Linux
requirements"); with `enabled = false` (macOS) only plaintext connections can, so an upgrade of a node with TLS
clients or mesh links is rolled back. Pass `--pidfile <path>` to `ircd` to have every successor rewrite it, and
run it under a supervisor that does not stop the service when the first process exits: with systemd use
`Type=notify` with `NotifyAccess=all` (right before it exits the old process sends `MAINPID=<successor's pid>` and
waits, at most 1 s, for systemd to confirm it with `BARRIER=1`, so systemd does not take the old process's exit
for the end of the service; the successor also sends `MAINPID` and `READY=1` itself; ready-made units are in
[`contrib/systemd/`](../contrib/systemd/), explained in [INSTALL.md](../INSTALL.md#systemd)); the Docker image's entrypoint
stays PID 1, forwards SIGTERM to the pid in the pidfile, reaps the old processes and exits when no `ircd` is
left.

The image ships two builds of the same code, `ircd` and `ircd-next`. Their build ids differ (`GET /upgrade/status`
shows `ircd 0.1.0 (ircd-next)`), so you can try an upgrade in a running container:

```sh
docker exec <container> ircd upgrade --config /etc/ircu3/node.toml   # test configs point [upgrade] binary at ircd-next
```

The Docker scenarios (`crates/scenarios/tests/upgrade.rs`, part of `just docker-test-quick`/`docker-test-full`)
upgrade every node of a running test network while TLS 1.3, TLS 1.2 and plaintext clients chat. The checks: no
client disconnects, every message arrives exactly once and in order, no node restarts and no link flaps. Over 100
upgrades the freeze was p50 1 ms and p99 9 ms (max 12 ms). Each fault hook rolls back with no client impact. A rollout
can also raise `max_rules_version` with an upgrade, and the network moves to the new rules once every node
advertises them.
These scenarios need kTLS on the Docker host and skip without it. Pick the daemon with `DOCKER_CONTEXT` (for example
`DOCKER_CONTEXT=colima-rekey`) or `DOCKER_HOST`.

### Rules versions

The rules version names the replicated behaviour every member applies: the event encodings and the apply rules. Every
member must apply the same rules, so a change to them is a new rules version that the network activates as a whole.
A network starts on rules **1**, which holds everything the network replicates (channels and IRCu's merge rules,
splits, the signed network config, Hydra and resume, IRCu parity with the operator commands and network-wide operator
status, the P10 border, S-lines and service members). This build runs the released rules up to **2** and advertises
2 (`max_rules_version` defaults to it); it also holds the unreleased rules 3 (below).

Rules version **2** adds, on top of 1:

- users' TLS client certificate fingerprints (the SHA-256 of the certificate, 64 lowercase hex digits, as ircu2
  keeps it), recorded with the introduction and updated after a resume or a Hydra promotion onto another
  certificate; never shown to clients, held by every replica (service members included) and handed to a service
  through `ServiceCore::tls_fingerprint` with the `user.tls.fingerprint` scope, and sent to the P10 side after `+z`
  with `network_features`;
- a service's channel `MODE` or `OPMODE` with the channel's timestamp (scope `channel.ts`): an older one becomes the
  channel's without wiping anything, a newer one is refused;
- a heal compares the copies of a channel by their timestamp in whole seconds, as ircu2's `BURST` does: copies
  created in the same second (on two sides a few milliseconds apart, or one P10 timestamp taken in through two
  servers) are an equal TS and merge without wiping modes, bans, topic or status and without Net Rider kicks, where
  rules 1 lets the earlier one win alone;
- a service grant with the `user.opmode` scope may list no `oper_classes`: the service then sets `+x` and takes
  `+o` away, but cannot give `+o`. On rules 1 a signed config with such a grant is refused.

Rules version **3** is unreleased: this build applies it but advertises it only under the test-only
`[test] allow_unreleased_rules`, so no production network activates it yet. It adds, on top of 2:

- a service member's pseudo-user has no SILENCE cap: every change that applies is kept, past 25 entries and the
  list's byte budget, as ircu2 checks those limits only for its own users and so not for a services server's (GNUWorld's
  X). Every other user is capped as before. On rules 2 a pseudo-user's list is capped as every user's. Nothing
  changes on the wire or in the state's encodings.

On rules 1 servers of this build apply exactly as a rules-1 build does and create nothing a rules-1 build cannot
read: no fingerprint event or op is sent, the timestamped modes are refused, a `user.opmode` grant without classes
is refused, and the state, snapshots, merge blobs and hot-reload blobs encode byte for byte as before. So a network
on rules 1 takes this build by rolling and hot upgrades, with old and new servers side by side. The new scopes may
stand in a signed config only once every member runs this build: an earlier build cannot read a config that names
them.

How a version activates: each server advertises its `max_rules_version`, and the network moves to a new version only
once **every** member (service members aside) advertises it. A member that advertises less keeps the whole network
on the older version, so a server configured with `max_rules_version = 1` holds a network of this build on rules 1.
When the last member advertises the new version the network activates it by itself and every server announces
`*** Notice -- Network rules version <n> activated` to its operators. A new config may not lower
`max_rules_version` below the rules version the network runs: activation is one-way, and a network on rules 2 never
goes back to 1. A server that sees the network run a version it does not support halts (`unsupported rules version
<n>`) rather than apply rules it does not know.

To move a network from rules 1 to 2, upgrade every member to this build by hot reload (`ircd upgrade`, no client or
link drops). Upgrade the **service members first**, then the leaves and hubs: service members do not count towards
activation, so a service member still on a rules-1 build halts when the last hub advertises 2 and the network
activates it. To upgrade without activating rules 2 yet, set `max_rules_version = 1` on at least one member that is
not a service member and raise it later by a hot reload. `[test] allow_unreleased_rules` (test-control builds only)
lets a server advertise a version past the released one (rules 3 in this build), for testing the next version
before its release.

## Upgrading

A network is upgraded one server at a time, with no downtime: every server keeps linking with servers of the previous
release while the others are upgraded. Two separate versions make that work, and they move independently:

- the **mesh protocol** version: how bytes travel on a mesh link (frame layout and encodings). Negotiated per link,
  so a link between an old and a new server simply uses the old protocol, and raised in-band once both ends speak a
  newer one.
- the **rules version**: what every server applies to the replicated state (see [Rules versions](#rules-versions)).
  It changes for the whole network at once, only after every member advertises the new one.

### Rolling upgrades and the mesh protocol

Each build speaks a window of mesh protocol versions: its own and, once there is one, the one before it. When a mesh
link comes up (dialled or accepted, after the TLS handshake), both servers first send a version preamble with the
lowest and highest protocol they speak and the build they run. Each then picks the highest version both speak and
from then on reads only frames of that version on the link; beacons, events, client messages, remote queries,
snapshots and side states all travel in it. Two servers whose windows do not overlap do not link: the server that
refuses logs the link closing with

```text
no common mesh protocol: the peer speaks 1, this server 2 to 3 (peer build "ircu3 0.1.0")
```

and counts the refusal in `GET /state` (`counters.protocol_mismatches`); the other sees the link go down. `GET /summary` shows the version every link runs
(`links[].protocol`), so you can watch a rollout move links to the new protocol as both ends are upgraded.

This release speaks mesh protocols **2 and 3**. A network on an earlier development build (which spoke protocols
numbered 3 to 5) does not link with it: restart the whole network onto this release (see
[Restarting the whole network](#restarting-the-whole-network)). Protocol 2 carries the topology each server sends
with its beacons with **link reports**: for each of its link neighbours since when the link is up or down, its
hold-down (an operator `SQUIT` or flap damping, and until when) and its failing dials (the step, the error, how many
attempts, since when), so that one server's `GET /summary` (`mesh[].link_reports`) and the admin map explain every
link of the mesh, not only its own. The topology also carries each server's **version string**
([Versions](#versions)), so every server knows which build every other one runs.

**Protocol 1 is retired.** This release does not speak it: a server that speaks protocol 1 only is refused, as
above. The last build that spoke it is `16b9b068` (protocols 1 to 3). To upgrade a network that runs a build of
protocol 1 only (such as `5f40bb69`), either upgrade it one server at a time to a build that speaks 1 to 3, such as
`16b9b068`, and then one server at a time to this release, or stop every server and start them all on this release
(in the order of [Restarting the whole network](#restarting-the-whole-network)). A hot upgrade straight from a
protocol 1 only build to this release closes each of its links (`protocol 1 is not spoken by this build`), and the
redialled links are refused by the servers still on protocol 1.

Protocol 3 adds the **message stream positions** (mesh-protocol.md, "Message stream positions"): right after a link
comes up each end tells the other where every server's client messages stand, so a server that has just started or
restarted delivers each other server's next `PRIVMSG` or `NOTICE` at once. Over a link of protocol 2, the
first message from each server after a cold start waits `msg_gap_timeout_ms` (2 s) for messages it may have
overtaken; a server gets the positions only when all its links speak protocol 3.

**Mixed versions are fine.** This release also speaks protocol 2: during a rolling upgrade from a release of
protocol 2, a link between an upgraded server and one not yet upgraded speaks protocol 2, links between upgraded
servers protocol 3. Both carry versions, so every server shows every version throughout. Neither the rules version
nor the replicated state changes with the mesh protocol, so nothing has to be activated or signed.

`GET /summary` also gives the hub's own established links their establishment time (`links[].established_ms`), so the
map shows exactly since when a link is up.

**Hot upgrades move links by themselves.** A hot reload (`ircd upgrade`) carries every mesh link over with the
protocol version it negotiated. If the new build speaks a newer protocol, it offers it on each of its links, and each
link whose other end speaks it too moves to the newest protocol both ends speak at once, without being dropped: no
`SQUIT` or `CONNECT` is needed. A link whose other end is not upgraded yet stays on the old protocol and moves when
that end is upgraded. `links[].protocol` in `GET /summary` shows the move, and `counters.protocol_switches` in
`GET /state` counts the links each server moved. Since a build speaks the protocol before its own, upgrade by one
release at a time: a link carried into a build that no longer speaks its version is closed
(`protocol <n> is not spoken by this build`) and dialled again in a version both speak.

### Versions

Every build has a **version string**, fixed when it is compiled: `ircu3-` and the release tag it was built from
(`ircu3-v0.1.0`), or, built from any other commit, the git revision as 12 hex digits (`ircu3-5f40bb6942d2`), with
`-dirty` when tracked files had uncommitted changes. A build from a `git archive` export (no `.git`) takes the tag or
revision git wrote into `crates/version/archive.txt`; one that cannot tell says `ircu3-unknown`. `IRCU3_VERSION` in
the build environment sets the part after `ircu3-` instead (1 to 58 bytes of printable ASCII without spaces); set it
for a build that sees neither, such as a container build that leaves out `.git`. `docker/Dockerfile` takes it as
the build argument `IRCU3_VERSION`, and `just docker-build` passes the id `docker/version-id.sh` prints for the work
tree. The
`-dirty` mark is checked when the commit, a branch or tag, or git's index changes (a commit or `git add`), not on
every edit.

The same string shows everywhere, so one value identifies a build wherever you look:

- `ircd --version`, `ircu3-gateway --version`, `ircu3-admin --version`;
- the IRC `VERSION` reply (`351 <nick> ircu3-v0.1.0.0 <server> :...`, ircu2's `<version>.<debug level>`), and `002`
  and `004`; `VERSION <server>` of another member is answered by that member with its own, and a P10 user's
  `VERSION` of a member's P10 server with that member's (as the mesh reports it);
- `GET /summary`: `version` for the server itself and `mesh[].version` for every server it hears (`null` until that
  server's first topology arrives, or for one that reports no version);
- `GET /upgrade/status` (`version`, next to the `build` id the upgrade's checks compare);
- `/metrics`: `ircu3_build_info{version,build}`;
- `ircu3-admin`: the members table, a member's panel and its card on the map; servers whose version differs from the
  one most run (on a tie, the hub's) are marked, and the **Versions** tile counts the members per version.

A service member reports the version of the ircu3 library it links, or its own program's
(`ServiceCore::set_version`, e.g. `rustworld-0.3.0`). The version string is for display; the hot upgrade compares
build ids (`IRCU3_BUILD_ID`), which it does not change.

### Order of an upgrade

1. Upgrade the servers one by one, by hot reload (`ircd upgrade`, no client or link drops) or by a restart. Links
   between upgraded servers move to the new protocol on their own (in-band after a hot reload, at the next link after
   a restart); links to servers not yet upgraded stay on the old one. Upgrade service members before the hubs when a release brings a new rules version
   (see [Service members](#service-members)).
2. Once every member runs the new build and advertises the new rules version (`max_rules_version`), the network
   activates it on its own and every server notices its operators. Nothing needs to be signed for that.
3. A network config is signed and rolled out independently of either version (`ircd network sign`, see
   [Network config and membership changes](#network-config-and-membership-changes-networktoml)).

### Restarting the whole network

A server that keeps running while the others restart carries the network's state: the restarted servers take its
history back, as a restarted server always does from a running member. So to start a network over from fresh state
(a new signed config chain, or a build that changes the replicated encoding before a release fixes it), stop
**every** member first, service members and the gateway included, then start the hubs, then the leaves, post the
signed config, and only then start the gateway and the service members. A member left running brings the old
history back into the new network.

## Try it with an IRC client

Docker is required. Build the image, then start the quick test network (3 hubs, 2 leaves; `full` is 5 hubs, 10 leaves):

```sh
just docker-build
just irc-up          # or: just irc-up full
```

`irc-up` waits until every node is ready, then prints each node's client addresses (published on
ephemeral host ports) and the test SASL accounts, and keeps running until Ctrl-C, which removes the
containers. The test accounts live in the network's fake policy service, `policyd` (one container per network,
the SASL backend every node's `[policy]` names, as production uses cservice-api); never reuse them:

```text
node     TLS (6697)             plaintext (6667)
hub1     127.0.0.1:55001        127.0.0.1:55002
...
SASL PLAIN accounts (account / password; the cluster's policyd checks them, authzid required):
  alice / alice-secret
  bob / bob-secret
  carol / carol-secret
  dave / dave-secret <TOTP code> (base32 secret JBSWY3DPEHPK3PXP)
  eve / eve-secret (suspended: always denied)
policyd test control: http://127.0.0.1:55100/_requests, POST http://127.0.0.1:55100/_script

Operator ([[oper]] on every node, any host, class oper; connect/exit notices on):
  /OPER admin admin-secret
  then /MODE <nick> +s +1851392 adds client connects/exits (here and elsewhere), nick changes and mesh events
```

Every test node has the operator entry `admin` / `admin-secret` (hosts `*@*`, class `oper`: IRCu's global
operator privileges, network-wide) and IRCu's `CONNEXIT_NOTICES` on. `/OPER admin admin-secret` gives `+owsg` and
IRCu's operator server notice mask (net junctions and breaks among others; failed OPER attempts need `+8192`); the
extra mask above adds client connects and exits, nick changes, other servers' clients and mesh events (links,
partitions, merges, restarts, network configs, rules versions). Operator status is replicated: every
server knows it.

The servers use self-signed certificates, so turn off certificate verification in your client.
The test network turns head-in-sand off (`[his]` with every flag `false`), so `MAP`, `LINKS`, `WHO`
and `WHOIS` show the real servers; a production node hides them by default, as IRCu does. It also
turns DNS and ident lookups off (`[lookup]`): the containers have no PTR records and no identd, so
hosts are IP addresses and user names start with `~`.
With irssi:

```text
/connect -tls -notls_verify 127.0.0.1 <TLS port>
```

With WeeChat:

```text
/server add ircu3 127.0.0.1/<TLS port> -tls -tls_verify=off
/connect ircu3
```

To log in with SASL, set the account before connecting, e.g. in WeeChat
`/set irc.server.ircu3.sasl_username alice` and `/set irc.server.ircu3.sasl_password alice-secret`.
In irssi, define a network with the account and a server in it:

```text
/network add -sasl_mechanism plain -sasl_username alice -sasl_password alice-secret ircu3
/server add -tls -notls_verify -network ircu3 127.0.0.1 <TLS port>
/connect ircu3
```


### Admin UI of the test network

While it runs, `irc-up` also serves the [network admin UI](#network-admin-ui-ircu3-admin) at
`http://127.0.0.1:8090/` (the URL is in the startup banner): `ircu3-admin` run in-process, without sign-in, next to the
fault control on the same port. Set `IRCU3_UI_PORT` for another port and `IRCU3_UI_BIND` for another listen address,
e.g. a LAN address (it has no sign-in: trusted networks only). It is read-only; `IRCU3_ADMIN=rw` lets it change things,
for trying config edits against the test network.

As in production it talks to one node's admin API (`hub1`; `IRCU3_DASHBOARD_NODE=<node>` for another, which may be an
`IRCU3_EXTRA_NODES` entry) and draws the whole mesh from that node's beacon digests: every server reports its direct
links, whom it hears, its branch, rules version and a state digest with its beacons, so one node knows all of it.
`IRCU3_DASHBOARD_MODE=all` adds what only the harness does: it also polls every node (and every extra node) directly
and shows their own views side by side on the Diagnostics page ("Every node's own view": a row per node with
incarnation, ready, phase, majority, rules and config versions, `log_len` and `state_hash`, a node whose admin API does
not answer within 800 ms shown offline, and the disagreements between them), e.g. to see both sides of a split.
`IRCU3_EXTRA_NODES=name=http://host:port[,…]` adds servers outside Docker (their admin API base URL, e.g. through an
SSH tunnel).

Ports are ephemeral and change on every start; `IRCU3_PORT_BASE=6667 just irc-up` pins them instead
(hub1 plaintext 6667, TLS 6697, admin 8167; each further member +1, in topology order).

`GET /api/map` and `GET /api/mesh` on the same port return the JSON the pages are drawn from.

### Watching server-to-server traffic

`IRCU3_TAP=<hub>` configures one more member, `tap`: a
leaf without votes, linked only to that hub, that logs every mesh frame it sends and receives and
every step of its connections. `irc-up` creates its container but leaves it idle (nothing waits
for it; the admin UI shows it down). `just s2s-tap`, in another terminal, is the server
joining: it starts the tap and shows its trace from the first line on (the hub's connection, the
TLS handshake, the `Hello` exchange, the initial sync), then the live traffic. Ctrl-C stops the
tap again, so the next run shows a fresh join with a new incarnation. If the tap is already
running (another viewer), `s2s-tap` says so and follows it live.

```sh
IRCU3_TAP=hub1 just irc-up
just s2s-tap                       # start the tap: its whole join, then live
just s2s-tap --filter lifecycle    # only connections: Connect, TlsHandshake, LinkUp, ...
just s2s-tap --all                 # beacons too
just s2s-tap hub2                  # any node: tracing is switched on, and back off on Ctrl-C
just s2s-tap hub2 --reconnect      # ...and its links dropped, to watch them handshake again
just s2s-tap hub2 --filter Event,Message
just s2s-tap --json | jq .         # one JSON object per line
```

Each line shows the time, both servers and the direction (`→` sent, `←` received, `•` a step of
the connection), the link id (`#-` before the connection is a link), the kind and its body as
JSON:

```text
10:00:00.101 tap • ?      #-   Connect         {"dir":"accept","local":"172.18.0.7:7000","remote":"172.18.0.2:41234"}
10:00:00.109 tap • hub1   #-   TlsHandshake    {"version":"TLSv1_3","cipher_suite":"TLS13_AES_256_GCM_SHA384","pinned_member":"hub1","pin_matched":true,"ms":7.9,...}
10:00:00.109 tap • hub1   #1   LinkUp          {"dir":"accept","local":"172.18.0.7:7000","remote":"172.18.0.2:41234"}
10:00:00.110 tap → hub1   #1   Hello           {...}
10:00:00.123 tap → hub1   #1   Ack             {"origin":"1:1765530000000","seq":42}
10:00:00.125 tap ← hub1   #1   Message         {"origin":"1:1765530000000","msg_seq":7,...}
```

The connection steps are `Connect` (both socket addresses; a dial also names the configured
address), `TlsHandshake` (TLS version, cipher suite, ALPN, the peer certificate's SHA-256, the
member it is pinned to, the handshake time), `HandshakeFailed` (the stage, `connect`,
`handshake`, `identify` or `admit`, and the error), `LinkUp` and `LinkDown` (with the reason:
`eof`, `read error: ...`, `write stalled`, `closed by node: <why>`, `dropped by test control`,
`shutdown`, ...). Beacons are hidden by default, with a summary line every 10 s instead
(`beacons: 120 in, 20 out, with hub1 ...`); `--all`, or `--filter` naming `Beacon`, shows them.
`--reconnect[=<peer>]` (not for the tap) closes the node's links through
`POST /links/drop {"peer":"<peer>"}` on the admin API; the dialling side redials at once.

Snapshot chunks are summarised (size, SHA-256 prefix, first bytes); `--full` (not for the tap)
shows their data. Underneath, `ircd` writes these lines to stderr with the tracing target
`ircu3::s2s`, switched on by `trace_frames = true` in `node.toml`, `IRCU3_TRACE_FRAMES=1`
(`IRCU3_TRACE_FULL=1` for full chunks), or at run time with `POST /trace {"frames":true}` on the
admin API. All of this exists only in `test-control` builds (`just docker-build`): traces contain
private messages, so release builds refuse the option and answer 404 on `/trace` and
`/links/drop`.

The plaintext port is enabled only in these test configs; a production `node.toml` leaves
`client_listen_plain` unset, so clients must use TLS. Connect clients to different nodes, join the
same channel and talk across servers. A connection that fails SASL three times gets `904` and is
then closed with `ERROR :Closing Link: ... (Too many authentication failures)`.

## IRC commands

Clients can use `CAP`, `AUTHENTICATE`, `PASS`, `NICK`, `USER`, `PING`, `PONG`, `QUIT`, `JOIN`,
`PART`, `KICK`, `TOPIC`, `INVITE`, `MODE`, `AWAY`, `PRIVMSG`, `NOTICE`, `TAGMSG`, `WHO` (with
WHOX fields, `354`), `WHOIS` (wildcards, idle time, TLS), `WHOWAS`, `NAMES`, `LIST` (IRCu's
filters, `LIST STOP`), `ISON`, `USERHOST`, `MOTD`, `LUSERS`, `VERSION`, `MAP`, `LINKS`, `ADMIN`,
`INFO`, `TIME`, `HELP`, `OPER` and `WALLOPS`, with IRCu's numerics; user modes `i`, `o`/`O`, `w`, `s`
(with a server notice mask, `008`) and `g`. The server also has IRCu's operator commands, among them `KILL`,
`GLINE`, `JUPE`, `STATS`, `TRACE`, `CONNECT`/`SQUIT`, `OPMODE` and `CLEARMODE`, the remote `<server>` forms of
queries and global operator status. Which file implements each command, and the numerics it answers, is in
[CODEMAP.md](CODEMAP.md); the deliberate differences are in [ircu-differences.md](ircu-differences.md).

Operators also have IRCu's masked messages: `PRIVMSG`/`NOTICE` to `$<server mask>` reach the clients of every
matching server (mesh members by their client-visible name, and the P10 servers behind the border), `$@<host mask>`
the clients whose displayed or real host matches, the mask shown as the target (`413` without a dot, `414` with a
wildcard after the last one; a scoped operator's message reaches only the servers its scope covers). An operator's
`PING <origin> <server>` is answered by that server (`402` for one there is none of), and `NAMES <channel> <server>`
too (`481` for anyone else, as IRCu). `PING` before registration is `451`, as IRCu.

### STATS

`STATS <query> [<server> [<param>]]` follows IRCu: a letter or a long name; anything else lists the queries. A
query whose `HIS_STATS_<letter>` is on (`[his] stats`; IRCu's defaults hide every letter but `u` and `w`) is
`481` for users. What each answers here:

| Query | Answer |
| --- | --- |
| `b`, `checks`, `iauth` | The registration checks and their counters, `249` (operators; see [Registration checks](#registration-checks)) |
| `c` (`connect`) | This server's mesh links in the network config: `213 C <server> * <port> 0 default` |
| `f`/`F` (`features`) | SET's features, changed ones or all: `238` |
| `g` (`glines`) | G-lines, matching `<param>` if given: `247` |
| `i` (`access`) | `[[client]]` blocks: `215` |
| `J` (`jupes`) | The network's nick jupes: `222 J <nick>` |
| `l` (`links`) | `211 Connection SendQ SendM SendKBytes RcveM RcveKBytes :Open since`, then per server link up now (mesh peers by client-visible name, the P10 link by its peer's name) `211 <name> 0 <sent> <KiB sent> <received> <KiB received> :<seconds>`: lines for a P10 link, chunks of bytes (transport reads and writes) for a mesh link; SendQ is not known to the server (`0`). With a mask as `<param>` (after the server: `STATS l <server> <mask>`), also this server's client connections whose nick matches it, with their lines; a mask with wildcards does not list other users' `+i` clients to a user |
| `m` (`commands`) | `212 <command> <count> <bytes>` per command registered clients sent here (what the connection answers itself, such as `PING` and the registration commands, is not counted) |
| `o` (`operators`) | `[[oper]]` blocks: `243 O <user>@<host> * <name> <class>` |
| `s` (`slines`) | S-lines and the hold queue: `240` (see [S-lines](#s-lines-the-spam-filter)) |
| `t` (`locals`) | `249` lines of totals since the server started (a hot reload keeps them): `accepts <n> refused <n>` (refused: IRCu's IPcheck throttle), `unknown commands <n> prefixes <n>` (prefixes: P10 lines from a source the gateway does not know), `wrong direction <n>` (P10 lines from the gateway's own side), then `Client server` and per clients and server links `connected`, `bytes sent`, `bytes recv` and `time connected` (seconds, live connections included) |
| `u` (`uptime`) | `242 :Server Up …` and `250 :Highest connection count: …` |
| `v` (`vservers`), `V` (`vserversmach`) | The servers seen, in IRCu's human (`v`, with a header) and machine (`V`) formats: `236` per server, this one, the visible mesh members and the P10 servers behind a visible border, matching `<param>` if given (`STATS v <server> <mask>`); fields below |
| `w` (`userload`) | IRCu's userload as notices: per kind the average of the last minute and hour (one decimal) and of today, yesterday and the day before. `local clients` are this server's clients (IRCu counts those from `DOMAINNAME`, which ircu3 has not), `total clients` the network's users, `total connections` this server's clients and server links |
| `y` (`classes`) | `218 Y <class> <pingfreq> 0 <maxlinks> <sendq> <maxflood> <clients> +` per `[[class]]` and the built-in `default` |
| `mesh` | The mesh node's state: `249` (operators) |
| `N` (`netconfig`) | The network config this server runs, one line: `N <network> <version> <head12> <signed-unix> <admin-key-fp12> <members> <links> <classes> <services> <on-disk>` |
| `M` (`members`) | Per member of the config, linked or not: `M <id> <name> <role> <votes> <mesh-address> <client-address> <reachable> <side>` |
| `operclasses` | `operclass <name> <scope> <privileges>` per operator class (`network` or the members it covers) |
| `settings` | `setting <table.key> <value>` for the signed `[settings]` and this server's `[his]` values that differ from the default; `STATS settings all` every value |
| `limits` | `limit <key> <value> <default>` per `[limits]` key |
| `p10` | The P10 border, one line: `p10 <gateway-member> <peer-name> <uworld> <uplinks> <network-features>` (`on`/`off`; every column `*` without a border) |
| `services` | `service <member> <linked> <max-pseudo-users> <umodes> <oper-classes> <nicks> <scopes>` per service grant |
| `quorum` | One line: `quorum <suspend-ms> <floor-votes> <votes-total> <votes-reachable>` |
| `netchain` | The last ten entries of the config chain, newest first: `netchain <version> <head12> <parent12> <signed-unix>` |

The other IRCu letters (DNS servers, event engine, histograms, modules, ports, memory, …) answer only `219`; `k`
too, as bans are network-wide (no `Kill` blocks).

**The network config queries** (`N`, `M`, `operclasses`, `settings`, `limits`, `p10`, `services`, `quorum`,
`netchain`; ircu3's, from letters and names IRCu does not use) are for operators only (`481` for users, whatever
`[his] stats` says: the signed config is not public), and so are `mesh` and `b`. Each answers one `249` line per item
with fixed columns, the first token naming the query, then `219`; an absent value is `*`, a list is comma-separated
without spaces. `STATS N <server>` asks another server for its view, which differs during a split or while a config
spreads. Addresses are shown; certificate and key pins are not.

- `<head12>`, `<parent12>`: the first 12 hex digits of a chain entry's id (the head is the entry `GET
  /network-config` serves as its `ETag`; a merge entry lists each parent). `<signed-unix>`: the signing time in Unix
  seconds, read from the version `ircd network sign` gives a config; `*` for a version set with `--version` and for
  a merge entry. `<admin-key-fp12>`: the first 12 hex digits of the admin key that must sign the next config.
  `<on-disk>`: `same` when this server's `network.toml` describes the running config (the version and admin key,
  which the file does not carry, left aside), `differs` when it does not (copy the signed `network.toml` there),
  `none` without a file (a server started from a seed).
- `M`: `<role>` is `hub`, `leaf`, `service` or `gateway`; `<reachable>` `yes` when this server hears the member
  now; `<side>` `here` while the member is on this server's side of a split (every member while none was seen), else
  `away`. Without a signed config, `N` and `M` show the start-up network.
- `settings`: the `[his]` keys are `node.toml`'s (`his.trace`, `his.stats.k`, …); a string value may hold spaces
  (`his.serverinfo`), as the last column.
- `services`: `<linked>` is whether the member is visible from here; `<umodes>` the letters its pseudo-users may
  carry. `quorum`: the votes of every member, and of the members reachable now.

**`v`/`V`** have ircu2's columns (`s_stats.c` `stats_servers_verbose`; `v`: `%-20s %-20s %c%c%c%c%c%c %4i %-8s %5i
%4i %4i %4i %5i %6i P%-2i %10Tu %s` under a header, `V`: `%s %s %c%c%c%c%c%c %i %s %u %i %i %i %i %i %i P%i %Tu
:%s`), filled from what the mesh knows:

| Field | Mesh member | P10 server |
| --- | --- | --- |
| Servername, Uplink | Client-visible name; the uplink and hops are those LINKS shows (this server is its own uplink, at 0 hops) | Its name and uplink, the hops behind the border |
| Flags `B A H S 6 Z` | `H` a hub, `S` a service member, `6` an IPv6 mesh address, `Z` every member but this server (mesh links are TLS); `B` and `A` never | `B` while bursting, `H`, `S`, `6`, `Z` as its `SERVER` line flags; `A` never (no burst acknowledgement is tracked) |
| Numeric | Its P10 numeric (the border's numeric plus its id; `*` without a P10 border), then its mesh id | Its numeric, then its integer form |
| Lag | Seconds since its latest beacon (0 for this server) | 0 |
| RTT, Up, Down | 0: ircu3 measures no round trip, as ircu2 shows them without AsLL | 0 |
| Users, Max | Its visible users; 262143 (`]]]`, the capacity the border announces) | Its users; 0 (not kept) |
| Proto | The mesh protocol of this server's direct link to it (this server's own for itself, 0 without a direct link) | `10` from its `P10`/`J10` |
| LinkTS | When this server's direct link to it was established (this server's start for itself, 0 without a direct link) | Its link timestamp |
| Info | `ircu3 mesh server` | Its description |

### Differences from IRCu

The deliberate differences and the opt-in extras are listed in [ircu-differences.md](ircu-differences.md). Not supported: `ANNOUNCE_INVITES` (IRCv3 `invite-notify` tells channel members of invites), `PROVIDER`,
`MOTD_BANNER` and `NODEFAULTMOTD` (the MOTD is sent in full at registration), `TRUST_USERNAME` and
`STRICT_USERNAME`.

## Netsplits

Clients see splits and merges as on IRCu ([docs/design/split-semantics.md](design/split-semantics.md)):

- **Split:** users of the servers on the other side `QUIT :*.net *.split` (with `[his] netsplit = false`:
  `<this server> <their server>`), once, at the `Netsplit`, which comes in two stages:
  - **Stage 1 (silent), a few seconds in.** A server that falls silent is cut off by a `Partition` once the
    reachability timeout and the partition settle time have passed (about 4 s at the defaults). Its users stay as they
    were (a **soft split**): WHOIS, WHO, NAMES, LUSERS and MAP show them, messages to them are accepted (no `401`),
    their nicks are in use, and what their server sent that reached this side is held and delivered in order at the
    heal. A server that comes back within stage 1 shows clients no split at all. Finality, checkpoints and Hydra move
    on: a Hydra session whose primary is on the silent server is promoted on its standby at stage 1.
  - **Stage 2 (the netsplit), after twice `ping_freq_secs`** (180 s at the default 90) without a beacon from the
    server, as IRCu pings a server link out after twice its class `pingfreq`. The side's leader emits the `Netsplit`
    and clients see the QUITs. A server that shuts down cleanly says goodbye on its links first, and its neighbours
    end its soft split as soon as it is partitioned off (a few seconds). A restarted server's old users go at once. A
    link that merely drops (EOF, reset) does not hasten stage 2.

  After the `Netsplit` a channel left empty is gone on this side: whoever joins it next recreates it and gets op
  (`JOIN`, `353 … :@nick`). Nicks of the other side are free here meanwhile. Messages: what reached a server is held
  there (receiving side) and delivered after the state changes it depends on; no server keeps its own users'
  messages to send later. A message to a soft server's user sent while this server has no live link leading there
  is accepted and lost, as in IRCu, where what a server cannot send over a live link is gone.
- **Merge (netjoin):** the other side's users `JOIN` back and the server gives their status (`:*.<net> MODE #c +ov
  …`). Where both sides had the channel the older one wins: on the newer side the server clears the topic
  (`TOPIC #c :`), takes back ops, voices, modes, key, limit and bans in one `MODE` (`-o…-…+o…`), and kicks its
  members with `KICK #c nick :Net Rider` if the older channel is invite-only or has another key. A channel that existed
  before the split merges both sides' changes. A nick taken on both sides during the split: the older claim stays,
  the other client gets `436` and `ERROR :Closing Link: nick by *.<net> (Killed (*.<net> (overruled by older
  nick)))`, and everyone else sees it quit with that reason. A netjoin may queue up to twice a client's SendQ.
- **Operators** see the mesh's `Partition: …` and `Merge: …` notices (`SNO_NETWORK`) at stage 1 and its heal, `Net
  break: <this server> <server> (no longer visible)` (`SNO_NETWORK`) at the `Netsplit`, and `Net junction` when a
  server is first seen linked. `/summary` and `/state` list the servers of a soft split as `soft_split: [{server,
  since_ms, netsplit_in_ms}]` (`since_ms`: wall time of the `Partition`; `netsplit_in_ms`: the countdown to the
  `Netsplit` on this server, 0 once due, back to the full 180 s while the server is heard again).
- **P10 side:** the P10 network (services, a linked ircu2 network) stays with the side of the P10 gateway while that
  side has a hub; a gateway cut off from every hub squits it within its hub lease, so then neither side keeps it until
  the heal ([Hub lease and isolation](gateway.md#hub-lease-and-isolation)).

A member's optional `client_address` (`host:port`, normally its TLS client port) is something else: the **public**
address clients reach it at. It is signed like the rest, and its only use is Hydra's `HYDRA SERVERS` advice: a
Hydra primary's server tells the client which servers to attach its standbys to by these addresses (members without
one are never suggested; no server name and no mesh `address` is ever sent to clients). Leave it out on servers
that should not take standbys. Adding or changing it changes the signed bytes of the config: sign a new version as
for any other edit.

### Lagging servers

Nothing in the mesh waits for one server: a client's change is applied where it arrives first and its messages are
flooded, so a lagging server delays what its own clients see and send, not what the others see of each other. What a
lagging server does to the rest depends on how it lags (measured in the simulator, `crates/sim/tests/lag.rs`, and on
Docker; design notes in [split-semantics.md](design/split-semantics.md#lagging-servers-and-flapping-links)):

- **Lag under `reachability_timeout_ms`** (one-way latency up to about 2 s at the default, jitter included): the
  server stays linked and visible. Finality trails by about its round trip plus a heartbeat, with peaks of a few
  round trips while a checkpoint waits for its side state: W, compaction, checkpoints and services that follow final
  events lag by that much (1.5 s one-way: about 4 s, peaks of 12 s). Clients elsewhere see nothing.
- **Lag past it, minutes of it, heavy loss, a black hole:** its beacons stop arriving in time, so the mesh partitions
  it off after the reachability timeout and the partition settle time (stage 1, about 4 s), silently for the clients,
  and merges it back once it is in time again: if that is within twice `ping_freq_secs` (180 s), clients see nothing
  of it but its users' messages arriving late, in order. Only a server not heard for 180 s is split off for the
  clients (stage 2: QUITs, and a netjoin when it comes back). Finality and checkpoints of the rest keep moving
  throughout. The heal is a Merge of the sides' states, so however long the server was away nothing is replayed
  beyond what was in flight and the replay buffer (`replay_buffer_max_events`) is not involved.
- **Dead links:** a link that carries no byte for twice `ping_freq_secs` is closed ("Ping timeout", as IRCu's server
  links), not by TCP's retransmission timeout (15 minutes or more for a link that drops everything without a RST). A
  link silent for twice the reachability timeout (4 s) gets a **probe dial**: the server that dials the peer opens a
  second connection alongside it (one at a time, again after 4 s, 8 s, … up to `ping_freq`), and once that one says
  Hello the silent link is closed ("superseded by a new link", `links_superseded` in `/state`; not a failure for flap
  damping). A connection that a NAT or a firewall dropped silently is replaced within seconds of the path working
  again; what was queued on it is lost with it.
- **A slow reader** (a peer that keeps talking but reads too slowly: CPU-starved, or a link that delivers a few bytes
  a second one way): its own beacons keep it reachable while what it is sent piles up in socket buffers, and its view
  of the network grows ever older. A server closes a link whose peer's frontier trails its own by more than 13 s for
  4 s at the defaults (4 reachability timeouts plus 2 heartbeats and the settle times, for the settle times; "peer
  not keeping up" in the `link down` log), and the peer is split off like a silent one: finality of the rest stalls
  for about 20 s instead of for as long as the peer lags. Before that, the host's own limits apply to every link: 64 MiB queued
  ("Max SendQ exceeded"), and `ping_freq` for any one write (`LinkLimits`; IRCu's SendQ for servers), and the actor
  never waits for a link: a full link only fills its own queue. Client connections have IRCu's SendQ (`[[class]]
  sendq`).
- **Flap damping:** the first time in 15 minutes a server closes a link to a peer as failing ("Ping timeout", or not
  keeping up) the link may come back at once; each further time the peer's links are held down for 30 s, doubling up to 10
  minutes (as IRCu's connect frequency spaces out reconnects). Without it a link flapping around the timeouts split
  and merged its peer every few seconds and kept the leader from ever checkpointing. Held links are refused with
  "held down" (the other end does not know of the hold and keeps redialling at its backoff, every 2 s, so expect a
  `link down` line per attempt meanwhile); `CONNECT` ends a hold, as after `SQUIT`. The counters are `links_held_down` and `flap_holds` in
  `/state`. Only failing closes count: a partition or a firewall cut shorter than the Ping timeout (twice
  `ping_freq_secs`) closes no link, so short cuts, however often, never hold a link down. The count and the hold
  belong to the peer's incarnation: a peer that restarted since is taken at once (its Hello names its new
  incarnation) and starts with a clean count, as IRCu takes a restarted server's connection whatever its connect
  frequency held back on this side. A `SQUIT` hold refuses the peer whatever incarnation it comes back with.
- **Messages around such a split:** what a server's users send while their server is shown here but not visible
  (it stopped answering in time and is not split off yet, or is in a soft split) is held, in order, until the server
  is visible again, then delivered after the state changes it depends on (a `NICK`, then the messages with the new
  prefix); at the `Netsplit` it is dropped (counter `msg_hold_dropped` in `/state`). Held messages take at most
  `msg_hold_max_bytes` per server (default 256 MiB); past that the oldest are dropped (counter `msg_hold_overflow`),
  and the first drop of each episode gives operators the server notice `Messages held for <server> reached <n> MiB:
  dropping the oldest until the link heals or the server splits (msg_hold_max_bytes)` (`SNO_NETWORK`) and a log
  warning. Holding happens only on the receiving side, for what reached a server: no server keeps its own users'
  messages to send later. A message sent into a link that then closes (a Ping timeout, a probe dial superseding it,
  a reset) is lost, as in IRCu: messages are not retransmitted. So is one sent to a soft server's user while the
  sender's server has no live link leading there: it is accepted (the user is still shown) and flooded into no link.
  No message is delivered twice.

What users and operators see, by how long a server is silent (defaults):

| Silent for | Clients elsewhere | Operators | Mesh |
|---|---|---|---|
| under 2 s | nothing | nothing | nothing; W trails by the lag |
| 2 s | nothing | nothing | beacons stop counting (unreachable) |
| about 4 s | nothing: its users stay shown, their messages wait | `Partition: …` (`SNO_NETWORK`); `soft_split` in `/summary` with `netsplit_in_ms` | stage 1: `Partition`, Hydra promotes, W and checkpoints move on; probe dials from 4 s |
| back before 180 s | its users' held messages arrive in order | `Merge: …` | heal (Merge), later heals of a flapping server held 15 s, 30 s, … |
| 180 s | `QUIT :*.net *.split` of its users | `Net break` (`SNO_NETWORK`) | stage 2: `Netsplit`; its links close ("Ping timeout") |
| back after 180 s | netjoin (`JOIN`, `MODE +ov`) | `Net junction` | heal (Merge) |

Raising `reachability_timeout_ms` tolerates more lag before stage 1 at the cost of noticing real splits later; the
Hello deadline, the probe dials and the slow-reader bound scale with it. It must be at least twice
`heartbeat_interval_ms` (a server refuses to start otherwise): reachability is judged once per heartbeat, so a
shorter timeout drops healthy peers in and out of reach. `ping_freq_secs` sets how long a silent
server stays shown to clients (and when its links are pinged out); keep it the same on every server.

## Hydra demo

Hydra ([docs/design/hydra.md](design/hydra.md), cap `undernet.org/hydra`, the IRCv3 draft's `draft/hydra`, offered
only over TLS) attaches one session (one nick,
its channels) through several connections on different servers: one primary sends, standbys receive the same
traffic, and when the primary's leaf is split off or dies a standby is promoted without anyone seeing the user
quit.

```sh
just docker-build                # once: the ircu3:test image
just hydra-demo                  # mode split (default); also: just hydra-demo kill, handoff, resume
just hydra-demo split explicit   # the client is given leaf1 and leaf2 instead of following the advice
```

The demo starts 3 hubs and 3 leaves with a signed network config, prints the client addresses and
the admin UI URL (as `irc-up`), joins an observer (`bob`) to `#hydra` on leaf3 and runs the Python client
[contrib/hydra-client/hydra_client.py](../contrib/hydra-client/hydra_client.py) as `alice`: primary on leaf1 and, by
default (`servers="advice"`), nothing else: the client attaches its standby where the network's `HYDRA SERVERS`
advice says (the harness renders every member's published TLS port as its `client_address`, so this needs fixed ports;
for leaf1, whose uplinks are hub1 and hub2, hub3 comes first: it shares no uplink), and after a promotion attaches a
new standby from the new advice. With `servers="explicit"` it gets `--servers <leaf1>,<leaf2>` and keeps a standby on
leaf2 as before. A line every second. Its feed (`client |` lines) shows each message once, deduplicated by `msgid` and tagged
with the connection that delivered it first, and the migration events (`STANDBY`, `PRIMARY: promoted, generation N`,
`DETACHED`; `DETACHED ISOLATED` when the cut-off primary is killed and the client continues through the promoted
standby). After ~10 s leaf1 is cut off from every other member (`split`), killed (`kill`), the
client hands off (`handoff`) or drops every connection and resumes on leaf2 (`resume`); 10 s later the partition heals, leaf1 restarts or the session is handed back, and the
client re-attaches a standby (explicit: on leaf1; advice: where advised, right after the promotion) with the new
token. The summary lists per phase what the observer saw, the
takeover and recovery times and the client's counters; the demo exits non-zero if the observer saw alice `QUIT` or
`JOIN`, she stopped talking in a phase, the client lost its session or the network did not converge. Lines sent
through the cut-off primary in the takeover window are lost (at most once, by design) and listed as missing ticks.
In `split` mode leaf1's own side holds none of alice's uplinks (its hub link neighbours, her session's domain) while
her standby on leaf2 is acked, so leaf1 kills the old primary at once (`HYDRA DETACHED ISOLATED`); a primary that only
loses its lease briefly (shorter than the isolation grace, twice the reachability timeout plus the partition settle time) is held silently and
carries on.

Ports are fixed from `IRCU3_PORT_BASE` (default 26667 in the recipe, so a restarted leaf keeps its address);
`IRCU3_UI_PORT` moves the admin UI and `HYDRA_DEMO_KEEP=1` keeps the network up after the summary. The client
also runs on its own against any Hydra network. Given one server it follows the advice (shown on its own yellow
line, `*** HYDRA SERVERS advice: …`): `--standbys N` (1 to 3, default 1) standbys on the advised servers in the
advised order, a server that refuses or is unreachable skipped and retried with exponential backoff (1 s doubling to
30 s, with jitter; reset on success) only while the advice still lists it. Given several servers it attaches a
standby on each of the others instead (the operator's override; `--auto` follows the advice anyway). When the network
ends the session (an operator `KILL`, or `HYDRA DETACHED SESSION_ENDED`) the client prints `*** SESSION ENDED: …`,
stops and exits with status 3 (1: the session was lost, 2: setup failed):

```sh
# one server: standbys where the network advises (leaf1 of a kept demo network)
python3 contrib/hydra-client/hydra_client.py --servers 127.0.0.1:26700 \
    --account alice --password alice-secret --nick alice --channel '#hydra' --insecure --say-every 5
# explicit servers: a standby on leaf2, the advice only shown
python3 contrib/hydra-client/hydra_client.py --servers 127.0.0.1:26700,127.0.0.1:26701 \
    --account alice --password alice-secret --nick alice --channel '#hydra' --insecure --say-every 5
```

The client always uses TLS: servers offer Hydra only over TLS (or to a `WEBIRC` gateway's client marked `secure`),
and on a plaintext connection the client stops with `NEED_CAPS`. It requests `echo-message` with the other required
caps, keeps no more standbys than the cap's `standbys=<n>` value allows, and at `HYDRA PRIMARY` sends again, through
the new primary, every message whose echo no connection has shown (it may have been lost in the failover; one the
network ran whose echo had not arrived yet is then sent twice). After a `RESUME` the `HYDRA PRIMARY` line follows the
resume batch. `--cafile` verifies the servers' certificates, `--raw` (also `-v`,
`--verbose`) shows every raw IRC line on every connection, sent (`>>`) and received (`<<`). In a terminal raw IRC is
cyan on the primary and magenta on standbys, and the client's own lines (what it understood and did: promotions, queued lines, channel text) bold yellow;
`--color` forces colours, `--no-color` or `NO_COLOR` turns them off. Typed lines go to the channel; `/handoff`, `/list`, `/status`, `/raw <line>` and `/quit` control the session.
It also requests `undernet.org/resume` when offered (servers offer it only with `[resume] enabled = true` in `node.toml`, off by default; see [resume.md](design/resume.md)). Its unit tests: `cd
contrib/hydra-client && python3 -m unittest`. The scenarios in `crates/scenarios/tests/hydra.rs` run the same flows
on the simulator and, with `IRCU3_DOCKER=1`, in Docker (including the Python client).

