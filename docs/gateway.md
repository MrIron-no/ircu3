# The P10 gateway (`ircu3-gateway`)

How to link an ircu3 network to P10 servers: GNUWorld (Undernet's services) or an ircu2 network. For building, the
other configs and the admin API see [operating.md](operating.md); for the design see
[design/p10-border.md](design/p10-border.md).

## Contents

- [Quickstart](#quickstart) · [How the gateway works](#how-the-gateway-works)
- [`gateway.toml`](#gatewaytoml) · [Running the gateway](#running-the-gateway) · [Upgrading the gateway](#upgrading-the-gateway)
- [P10 links (`[[p10_link]]`)](#p10-links-p10_link) · [Compatibility with older P10 servers](#compatibility-with-older-p10-servers)
- [Gateway members](#gateway-members): [Hub lease and isolation](#hub-lease-and-isolation) · [Moving the P10 link](#moving-the-p10-link)
- [Linking GNUWorld (or an ircu2 server)](#linking-gnuworld-or-an-ircu2-server)
- [Trying it on the test network](#trying-it-on-the-test-network)

## Quickstart

The P10 side sees the mesh as one P10 server, the gateway's (`[p10] name`), with every member that carries users as a
server of its own directly below it, and a Hydra server for Hydra sessions. The gateway is a mesh member of its own,
running `ircu3-gateway` instead of `ircd`; it takes no IRC clients.

**Recommended topology.** One gateway member. Link one P10 **hub**, an ircu2 server, to it, and link the P10 services
(GNUWorld) and any other P10 servers to that hub. Every P10 server, the hub included, gates what it sends towards
older peers with its own `FEATURE NETWORK_FEATURES`, so the gateway only has to match what its direct P10 peer
parses ([Compatibility with older P10 servers](#compatibility-with-older-p10-servers)). Linking GNUWorld straight to
the gateway works as well; the steps below do that, and the ircu2 variant differs only in step 6.

The example names: the hubs `hub1.example.net` and `hub2.example.net`, the gateway `gw1.example.net` (member id 400)
and GNUWorld `services.example.net` at `192.0.2.51`.

1. **The gateway's mesh certificate.** Its SAN is the member name, as for any member:

   ```sh
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
       -subj /CN=gw1.example.net -addext subjectAltName=DNS:gw1.example.net \
       -keyout gw1.example.net.key -out gw1.example.net.crt
   chmod 600 gw1.example.net.key
   ircd pin gw1.example.net.crt      # its cert_sha256 and key_sha256 (either pins it)
   ```

2. **The signed network config.** Add the gateway member, its links to the hubs and the `[p10]` table to the
   `network.toml` you sign (the full reference is [`examples/network.toml`](../examples/network.toml)):

   ```toml
   [[member]]
   name = "gw1.example.net"
   id = 400
   role = "gateway"                 # zero votes, no address, no client_address
   key_sha256 = "<the gateway's key_sha256>"   # or cert_sha256, or both

   [[link]]
   a = "hub1.example.net"
   b = "gw1.example.net"

   [[link]]
   a = "hub2.example.net"
   b = "gw1.example.net"

   [p10]
   name = "mesh.example.net"         # the mesh's P10 server name
   numeric = 1                       # the gateway's P10 numeric; member n is numeric + n
   description = "ExampleNet mesh"
   gateway = "gw1.example.net"
   uworld = ["services.example.net"] # IRCu's U:lines
   uplinks = ["services.example.net"]
   # network_features = false        # = GNUWorld's NEW_IRCU_FEATURES and the P10 hub's FEATURE NETWORK_FEATURES
   ```

   **The pairing rule:** `[p10] network_features` must equal GNUWorld's compile-time `NEW_IRCU_FEATURES`
   (`include/gnuworld_config.h`) and the P10 hub's `FEATURE NETWORK_FEATURES`. GNUWorld ships with
   `NEW_IRCU_FEATURES` undefined, so leave `network_features` off for a stock GNUWorld; SASL relayed to GNUWorld needs
   both on ([Compatibility with older P10 servers](#compatibility-with-older-p10-servers)).

   Sign it and post it to any server (with the server's admin token):

   ```sh
   curl -s -H "Authorization: Bearer $CHAIN_TOKEN" http://127.0.0.1:8080/network-chain > chain.json
   ircd network sign --key admin.key --current chain.json --out next.json network.toml
   curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
       --data-binary @next.json http://127.0.0.1:8080/network-config
   ```

   Every numeric `numeric + member id` (and `numeric + 1023`, the Hydra server's) must be free on the P10 side; the
   signing tool refuses a table that does not fit ([Numerics](#linking-gnuworld-or-an-ircu2-server)).

3. **The P10 link password.** One line of at most 20 bytes, owner-only, next to `gateway.toml`:

   ```sh
   openssl rand -hex 10 > /etc/ircu3/p10-services.pass
   chmod 600 /etc/ircu3/p10-services.pass
   ```

4. **`gateway.toml`.** The gateway dials its hubs and accepts GNUWorld ([`examples/gateway.toml`](../examples/gateway.toml)
   has every key):

   ```toml
   server_name = "gw1.example.net"
   server_id = 400
   network_config = "/etc/ircu3/network.toml"     # or network_cache and [[seed]] (operating.md, "Joining a new server")
   network_admin_key = "<the admin public key>"
   cert = "/etc/ircu3/certs/gw1.example.net.crt"
   key = "/etc/ircu3/certs/gw1.example.net.key"
   mesh_listen = "0.0.0.0:7000"
   admin_listen = "127.0.0.1:8080"
   p10_listen = "0.0.0.0:4400"

   [[peer]]
   name = "hub1.example.net"
   address = "hub1.example.net:7000"

   [[peer]]
   name = "hub2.example.net"
   address = "hub2.example.net:7000"

   [[p10_link]]
   name = "services.example.net"     # GNUWorld's server name
   accept_from = ["192.0.2.51"]
   password_file = "p10-services.pass"
   tls = false                       # GNUWorld on a private network; with TLS pin its certificate (cert_sha256 or key_sha256)
   allow_plaintext = true
   autoconnect = false               # GNUWorld dials
   ```

5. **Start it.** Under systemd, as `ircd` runs (the successor of a hot reload takes over the main pid):

   ```ini
   [Service]
   Type=notify
   NotifyAccess=all
   User=ircu3
   RuntimeDirectory=ircu3
   ExecStart=/usr/local/bin/ircu3-gateway --config /etc/ircu3/gateway.toml --pidfile /run/ircu3/gateway.pid
   ExecReload=/bin/kill -HUP $MAINPID
   ```

   Or in Docker: the server image's entrypoint runs `ircu3-gateway` when the container has
   `/etc/ircu3/gateway.toml` (and no `node.toml`):

   ```sh
   docker run -d --name gw1 --cap-add NET_ADMIN -v /etc/ircu3:/etc/ircu3 -p 7000:7000 -p 4400:4400 <ircu3 image>
   ```

   The gateway links to its hubs, catches up with the mesh and opens its P10 link gate once a hub has confirmed it for
   `p10_lease_stable_secs` (15 s).

6. **Point the P10 side at it.** Every P10 server directly linked to the gateway must announce IPv6 support, the `6`
   flag of its `SERVER` line (GNUWorld and ircu2 do); one that does not is refused (`IPv6 support (+6) required`).

   - **GNUWorld** (`gnuworld.conf`): `uplink` the gateway's address, `port` its `p10_listen` port, `password` the
     password file's line, `name` the `[[p10_link]]` name (in `[p10] uplinks` and `uworld`), `numeric` one that is not
     the mesh's, `tls = no` for a plaintext link.
   - **An ircu2 hub:** `[p10] uplinks` names the hub, and the `[[p10_link]]` entry gets the hub's `address` (the
     gateway dials) or `accept_from` (the hub dials). On the hub:

     ```
     Connect {
       name = "mesh.example.net";      # [p10] name
       host = "192.0.2.40";            # the gateway
       password = "<the password file's line>";
       port = 4400;
       class = "Server";
       hub = "*";
       autoconnect = no;
     };
     UWorld { name = "mesh.example.net"; };
     ```

     `UWorld` lets the hub accept the account logins (`AC`) of mesh users.

7. **Check it.** The gateway's `GET /summary` (and `/state`) shows `p10_link: "open"` while it may hold the link, else
   why not (`no_hub`, `lease_settling`, `catching_up`, `handoff`, …):

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/summary | jq .p10_link
   ```

   Operators on any server see `Net junction: gw1.example.net services.example.net` and `Completed net.burst from
   services.example.net.`; `/LINKS` lists `services.example.net` behind the gateway. On the P10 side `/MAP` (or
   GNUWorld's view of the network) shows `mesh.example.net` with one server per member below it
   (`hub1.example.net`, …, `hydra.mesh.example.net`), and `/msg X@services.example.net help` from a mesh client
   reaches X.

8. **Move the link to another gateway** (a standby gateway member with the same `[[p10_link]]` entries): change
   `[p10] gateway` in `network.toml`, sign and post it as in step 2. The old gateway closes its link (`P10 gateway
   moved`), the new one links once the old one reports the move; the P10 side sees one `SQUIT` and a new burst, and
   no mesh user is renumbered. Point GNUWorld at the new gateway (or give it both addresses). See
   [Moving the P10 link](#moving-the-p10-link).

9. **Upgrade it in place** with a hot reload: the P10 link stays up, the P10 side sees nothing.

   ```sh
   ircu3-gateway upgrade --config /etc/ircu3/gateway.toml
   ```

   See [Upgrading the gateway](#upgrading-the-gateway).

## How the gateway works

The P10 border runs in its own program, `ircu3-gateway`, on the network's gateway member (see
[Gateway members](#gateway-members)). The gateway is a full mesh member: it runs the same node and IRC server as
`ircd`, links to its hubs, holds the replicated state and answers remote queries, but it takes no IRC clients (a
client connection that reaches it anyway is closed: `this server is a gateway and takes no clients`). It listens for
the mesh, the admin API and P10 servers only, and looks nothing up in DNS or ident. Everything the P10 side sees of
the mesh (its users, channels, servers, MOTD and `ADMIN`) comes through it, and every mesh client reaches the P10 side
through it: messages, queries and registration checks travel the mesh to the gateway. Clients see the gateway in
`LINKS` and `MAP` as a mesh server without users of its own, with the P10 tree below it.

The two programs keep to their members: `ircd` refuses to run a member whose role in the network config is `gateway`
and refuses the P10 keys (`invalid field p10_listen: P10 links run on ircu3-gateway (gateway.toml), not the ircd`),
and `ircu3-gateway` runs only a gateway member.

## `gateway.toml`

`gateway.toml` has the format of `node.toml` and is read by the same parser, which refuses what a gateway does not
run. It takes:

| Keys | |
| --- | --- |
| `server_name`, `server_id`, `cert`, `key`, `network_config` (or `network_cache` and `[[seed]]`, see [Joining a new server](operating.md#joining-a-new-server)), `network_admin_key` | identity and network, as in `node.toml` |
| `mesh_listen`, `[[peer]]` | mesh links; a gateway has no `address` in the network config, so it dials its hubs |
| `replay_buffer_max_events`, `max_rules_version`, `ack_timeout_ms`, `heartbeat_interval_ms`, `reachability_timeout_ms`, `partition_settle_ms`, `hydra_lease_ms`, `gap_retry_ms`, `snapshot_timeout_ms`, `join_grace_ms`, `max_snapshot_bytes`, `msg_hold_max_bytes` | node tuning, as in `node.toml` |
| `p10_lease_stable_secs` | how long the hub lease must hold without a lapse before the P10 link opens again (default 15; 0: at once), see [Hub lease and isolation](#hub-lease-and-isolation) |
| `admin_listen`, `admin_token`, `network_chain_token` | the [admin API](operating.md#admin-api): `/state`, `/summary`, `/network-config`, `/network-chain`, `/upgrade` |
| `[metrics]` | the [Prometheus metrics](operating.md#metrics-prometheus), off by default; a gateway adds `ircu3_p10_link_open`, `ircu3_p10_link_up`, `ircu3_p10_servers` and `ircu3_p10_users` |
| `p10_listen`, `[[p10_link]]` | the P10 links, see [P10 links](#p10-links-p10_link) |
| `motd`, `[admin]`, `[his]`, `client_server_name` | what P10 users see of the gateway: its MOTD (`MO`), `ADMIN` (`AD`), head-in-sand |
| `[upgrade]` | [hot reload](operating.md#hot-reload) |
| `trace_frames`, `[test]` | test-control builds only |

Every client-facing key is refused with an error naming it, for example `invalid field client_listen: ircu3-gateway
takes no clients: client-facing settings belong in an ircd's node.toml`: `client_listen`, `client_listen_plain`,
`[[port]]`, `websocket_allowed_origins`, `client_cert`, `client_key`, `max_clients`, `max_clients_per_ip`,
`max_clients_per_48`, `max_handshakes`, `max_handshakes_per_ip`, `default_list_param`, `connexit_notices`,
`reload_notices`, `config_opercmds`, `hydra_ip_check`, `[policy]`, `[sasl]`, `[registration]`, `[resume]`,
`[[class]]`, `[[client]]`, `[[oper]]`, `[[webirc]]`, `[lookup]`, `[flood]`, `[ipcheck]`, `[caps]` and `[sts]`.

A complete, commented `gateway.toml` for GNUWorld connecting to the gateway is
[`examples/gateway.toml`](../examples/gateway.toml). Its core:

```toml
server_name = "gw1.example.net"
server_id = 400
network_config = "/etc/ircu3/network.toml"
mesh_listen = "0.0.0.0:7000"
p10_listen = "0.0.0.0:4400"            # where P10 servers connect to
cert = "/etc/ircu3/certs/gw1.example.net.crt"   # its mesh certificate, pinned in the network config
key = "/etc/ircu3/certs/gw1.example.net.key"

[[peer]]                               # the hubs it links to (a gateway links to hubs only)
name = "hub1.example.net"
address = "hub1.example.net:7000"

[[p10_link]]
name = "services.example.net"
accept_from = ["192.0.2.51"]
password_file = "p10-services.pass"
cert_sha256 = "<64 hex digits of GNUWorld's certificate>"   # or key_sha256: its public key's
autoconnect = false
```

## Running the gateway

```sh
ircu3-gateway --config /etc/ircu3/gateway.toml --pidfile /run/ircu3-gateway.pid
```

It runs like `ircd`: the same [Linux requirements](operating.md#linux-requirements-running-ircd) for hot reload (P10 links on TLS
run on kTLS, as mesh links do), `Type=notify` under systemd, SIGTERM or SIGINT to stop. It has no operators of its
own, so there is no `REHASH`: SIGHUP reloads `gateway.toml` (the MOTD, `[admin]`, `[his]`, `[[peer]]` and
`[[p10_link]]`); other changes take a restart or an upgrade. The Docker image ships `ircu3-gateway`, and its
entrypoint runs it instead of `ircd` when the container has `/etc/ircu3/gateway.toml`.

## Upgrading the gateway

`ircu3-gateway upgrade` is `ircd upgrade` for the gateway (see [Hot reload](operating.md#hot-reload)): it asks the admin API that
`gateway.toml` names to start the new binary (`[upgrade] binary`, default the running one's path) and waits for the
outcome; SIGUSR2 starts one too. The new process takes over every mesh link, the P10 listener and the P10 link with
its protocol state, its queued output and a partial line, in the same incarnation: the P10 side sees no SQUIT and
no burst, and the mesh no split. A P10 link on TLS crosses only on kTLS; with `[upgrade] enabled = false` the upgrade
of a gateway with a TLS link rolls back, and the old process runs on.

```sh
ircu3-gateway upgrade --config /etc/ircu3/gateway.toml
# upgrade 1765531234567-412-1 succeeded: pid 412 -> 9876 (ircd 0.1.0), frozen 3 ms
```

## P10 links (`[[p10_link]]`)

The P10 border ([design](design/p10-border.md)) links the mesh into an ircu2 network, or links GNUWorld (Undernet's
services) to the mesh, as one P10 server. Its links are `[[p10_link]]` entries of `gateway.toml`, IRCu's `Connect`
blocks for the P10 side. Only the gateway member the signed network config names in its `p10` table's `gateway` uses
them, and only while a hub confirms it (see "Hub lease and isolation" below); a standby gateway member loads them
and waits, with a log line.

```toml
# p10_listen = "0.0.0.0:4400"          # where P10 servers connect to (for accept_from); its own address

[[p10_link]]
name = "hub.undernet.example"          # the peer's server name, as its SERVER line gives it
address = "hub.undernet.example:4400"  # dial here (resolved at every dial); omit to only accept
# accept_from = ["192.0.2.10"]         # or/and accept it from these addresses (needs p10_listen)
password_file = "p10-hub.pass"         # the link password (PASS both ways), first line, at most 20
                                       # bytes (ircu2 PASSWDLEN); owner-only (chmod 600); relative to gateway.toml
cert_sha256 = "<64 hex digits>"        # TLS (the default): the peer's certificate is pinned ...
# key_sha256 = "<64 hex digits>"       # ... or its public key (kept by a renewal with the same key)
# tls = false                          # plaintext needs allow_plaintext = true as well
# allow_plaintext = false
# ping_freq_secs = 90                  # ircu2 Class pingfreq: silence for twice this closes the link
# autoconnect = true                   # default true with an address
# connect_freq_secs = 300              # ircu2 Class connectfreq: the longest wait between dials
# sendq = 20971520                     # bytes queued before "Max SendQ exceeded" closes the link
```

- **One link at a time.** A P10 tree must not get a loop, so the border keeps at most one P10 link:
  it dials the `autoconnect` entries in file order while none is up, and drops further connections
  (dialled or accepted) while one is. After a failed round or a dropped link it waits 1 s,
  doubling up to `connect_freq_secs`; a link that stayed up for a minute resets the wait.
- **TLS** pins the peer's certificate both ways: when the border dials, the server's certificate;
  when a P10 server connects, its client certificate (required). The pins are `cert_sha256` (the certificate's
  SHA-256, as ircu2's `tls fingerprint`) and `key_sha256` (its public key's, which a renewal that keeps the key does
  not change); each is one string or a list of up to 4, the peer matches any pin of either kind, and at least one is
  required. `ircd pin <cert.pem>` prints both; list the old and the new pin while the peer's certificate is replaced. The border presents its mesh
  certificate (`cert`/`key`); pin that on the ircu2 side (`Connect { tls = yes; tls fingerprint = "…"; }`).
  TLS 1.2 and 1.3 are offered. With hot reload on, the connection runs on kTLS like mesh links.
- **Hot reload** carries a P10 link over (descriptor and TLS state, the partial line, what is
  queued), so the P10 side sees no SQUIT. `p10_listen` is handed over too; a blob with it cannot go
  back to a build without P10 links.
- SIGHUP reloads `[[p10_link]]` (new entries are dialled, a link that is up stays until it drops);
  `p10_listen` changes with a restart or an upgrade. A border that stops being the border (a new
  signed config) closes its P10 link (`P10 gateway moved`), as does a border no hub confirms any more (`No hub
  reachable`).
- **On the link** the border speaks P10 as ircu2 does: `PASS` and `SERVER <p10.name> 1 <start> <now> J10
  <YY>]]] +h6 :<description>` (at once when it dials, after the peer's when it accepts), then its burst (the member
  servers as `P10`, past their own bursts) and `EB`, `EA` to the peer's `EB`, `PING` when the link is idle for `ping_freq_secs`. The peer's `SERVER` must name the entry,
  carry its password, speak `J10`/`P10` (or GNUWorld's `J11`; the border answers `J10`, so no P11 is negotiated) and
  be one of the `[p10] uplinks`; else the border answers `ERROR :Closing Link: … (Bad password)` (or `No Connect
  block`, `Incompatible protocol`, `Server not allowed`, `Server exists`) and closes. When the link drops, every P10 server and user leaves the mesh
  (`*.net *.split`); operators see `Net junction`/`Net break` notices on every server.
- **What mesh users see:** P10 users and servers like the mesh's own: WHOIS and WHO name the P10 server, LINKS and MAP
  list the P10 tree behind the border, `PRIVMSG X@channels.undernet.org` reaches X, accounts set by services (`AC`)
  show in WHOIS (`330`). Notices, messages and `WALLOPS` a P10 *server* sends show from that server
  (`:services.testnet NOTICE nick :…`); `$mask` broadcasts (`$*.net`, `$@*.host`) from a P10 operator or from a uworld
  or service server reach every matching mesh client (a server mask matches a client's server name or the mesh's P10
  name). Services' `OPMODE` of a mesh user (`+o`, `-o`, `+x`) applies network-wide when it comes from a `uworld` server:
  `+o` makes the user an operator of the `[p10] oper_class` (the client sees `MODE +owsg` and `381`), `+x` hides the
  host of a logged-in user. Remote queries aimed at a P10 server or a P10 user's server (`WHOIS X X`, `WHOIS
  services.testnet X`, `VERSION`, `TIME`, `ADMIN`, `INFO`, `MOTD`, `LUSERS`, `STATS`, `LINKS`, `WHOWAS <server>`) go to
  it over the link from any member, and its numerics come back (a query it does not answer, as GNUWorld ignores
  `ADMIN`, ends silently after 8 s). A server mask (`STATS u services.*`) picks a P10 server when no mesh server matches
  it. `TRACE` stops at the gateway: a mesh user's `TRACE` of a P10 server or user is not passed on. A numeric a P10 server sends a mesh user unasked reaches that user as on ircu2
  (`:services.testnet 401 nick …`, a numeric below 100 as 1xx, from the user's own server under `HIS_REWRITE` unless
  the user is an operator; a Hydra session's primary only): the gateway forwards it to the user's server. P10 users' queries of the mesh (`VERSION`, `TIME`, `ADMIN`, `INFO`, `MOTD`,
  `LUSERS`, `STATS`, `TRACE`, `WHOIS`) are answered as for another member's user. A P10 user's `WHOIS` of a mesh
  user includes the idle time and the WebIRC line, which the gateway asks of the user's own server; a server that does
  not answer within 5 s leaves them out.
- **Nick collisions** follow ircu2's rule between servers (`m_nick.c`): nick TS in seconds, user name and IP
  compared; of two different users the newer is killed (`overruled by older nick`), of the same user the older (`nick
  collision from same user@host`), and both on equal TS. A P10 `NICK` onto a mesh user's nick is decided so on both
  sides of the link. A collision inside the mesh (two members accepted the same nick at once, or a heal after a split)
  kills its loser in the mesh, and a loser the tree already knew gets the gateway's
  `<gateway> D <numnick> :<gateway name> (<reason>)`.
- **Accounts** carry their id and flags (ircu2's `acc_id` and `acc_flags`) both ways: a mesh user's `N` line has
  `+r account[:id[:flags]]` (the flags only after an id, as ircu2's `umode_str`), and the services' `AC <user>
  <account> [<id> [<flags>]]` sets them on the mesh user; a later change goes to the tree only with
  `network_features` (below). Clients do not see the flags; the replicated user holds them (`/state`).
- **Invites** go both ways. A P10 user's `INVITE` (`I`) of a mesh user reaches the target and lets it join past `+i`.
  A mesh user's `INVITE` of a P10 user, or a service pseudo-user's, goes to the P10 side as ircu2 relays one toward
  the target's server, `<inviter> I <nick> <#chan> <channel ts>`, and the P10 server lets its user join past `+i`.
  A service member's `INVITE` without a pseudo-user is refused when the service submits it: ircu2 refuses an invite
  from a server, so a service invites through one of its pseudo-users.
- **Protocol violations** (lines that do not parse, a refused `SERVER` or `NICK`) are noticed to operators
  (`Protocol Violation from <peer>: <why>`, server notice mask `HACK2`, at most 5 per minute); more than 100 within a
  minute close the link (`Too many protocol violations`, noticed under `NETWORK`). A line from a source the gateway
  does not know (a user that quit or was killed while the line was on its way) or from one of its own users or
  servers is dropped and only counted, as ircu2 does: `STATS t` `prefixes` and `wrong direction`.
- **P10 users are taken as ircu2 stores them.** An ident, host or realname longer than ircu2's `USERLEN` (10),
  `HOSTLEN` (63) or `REALLEN` (50) is cut, so users from a P10 server built with longer limits (a relay such as
  PyLink) are kept. A nick longer than 15 bytes or with a character IRC nicks may not hold is killed toward the peer
  with ircu2's reason and noticed (`Bad Nick: <nick> From: <source> <peer>`, mask `OLDSNO`), not counted as a
  violation.
- **Operator notices from the P10 side reach every server.** The gateway takes no clients, so the notices only it can
  give travel the mesh and every server shows them to its operators as its own server notices (with its own server
  name), under the usual notice masks:

  | Notice | Mask |
  | --- | --- |
  | `HACK(4): <source> MODE <channel> <changes> [<ts>]` (services' `OPMODE`, `CLEARMODE`, a uworld server's `MODE`), `Deop of +k user on <channel> by <server>` | `HACK4` |
  | `Nick collision on …`, `Nick change collision from …` | `OLDSNO` |
  | `Protocol Violation from <peer>: <why>` | `HACK2` |
  | `Link <peer> cancelled: …`, `SETTIME … ignored …`, `Received SQUIT <server> from <server> :`, `Received ERROR message from <peer>: …` | `OLDSNO` |
  | `Completed net.burst from <peer>.`, `<server> acknowledged end of net.burst.` | `NETWORK` |
  | `P10 link to <peer> closed: <why>` (too many protocol violations; the gateway moved, no `[p10]` table, no hub reachable, a handoff in progress) | `NETWORK` |

  Every server derives the rest from the replicated state on its own, as before: `Net junction`/`Net break` of P10
  servers, `Remote client connecting`/`exiting` of P10 users and the `Received KILL message …` of a P10 kill
  (`SERVKILL` for a server's, `OPERKILL` for an operator's). Delivery is best effort: a server cut off from the gateway
  misses what it sent meanwhile, and a gateway that loses its hubs (`No hub reachable`) reaches nobody with its notice;
  operators see the P10 side's `Net break` instead. Such a notice from any other member is not shown.
- **Outbound order and coalescing:** the border relays each mesh change to the P10 side on its own, at once and in
  the order the mesh applied them, with messages and invites in their place among the changes, as an ircu2 server
  relays each command it processes: a change undone right after it goes out too, and a message sent before its
  sender's `QUIT` arrives before it. A change of the peer's own that the mesh refused is bounced right after it. What
  it sends as a net change compares the whole state: a mesh heal or split, a P10 server's link, burst or split, a
  rewind, a config or rules change, a change of the servers shown, more than 4096 changes at once, and a mesh change
  that arrives before a batch of the peer's in the same pass. While the state is large these whole comparisons go out
  at most once per window (ten times the cost of one, about 10 ms per 1000 users and channels, at most 250 ms), and
  live changes behind a waiting one wait with it; one after a quiet spell goes out at once.

## Compatibility with older P10 servers

The latest ircu2 sends some server-to-server extensions only with `FEATURE NETWORK_FEATURES` (and `@time=` only with
`NETWORK_TIME` as well), because older ircu2 releases in production cannot parse them. The gateway follows the same
switches, in the signed config's `[p10]` table:

```toml
[p10]
network_features = false   # ircu2 FEATURE NETWORK_FEATURES
network_time = false       # ircu2 FEATURE NETWORK_TIME (only with network_features)
```

- **Off (the default)** the gateway sends nothing an older P10 server cannot parse: a TLS user's `+z` goes without the
  certificate fingerprint argument, and a user who is logged in gets no second `ACCOUNT` (a change of its account
  flags or a first account id is not sent). This differs from ircu2, whose default is on: a gateway must link to the
  P10 servers in production as they are.
- **On**, the gateway sends them as ircu2 `main` does: `+z <fingerprint>` (the SHA-256 of the user's TLS client
  certificate, 64 lowercase hex digits, which the mesh replicates from rules version 2; `_`, ircu2's "no certificate",
  for a user without one and on rules 1), and an `ACCOUNT` update when a logged-in user's flags change or it gets its
  first id. A rename or a different id is never sent; ircu2 refuses both. A fingerprint that changes later (a resume
  or a Hydra promotion onto a connection with another certificate) is not sent: P10 has no line for it. ircu2 relays a
  user's mode change only for the flags that changed (`send_umode_out`), so a `+z <fingerprint>` of a user already
  `+z` would reach no further than the gateway's peer, and `_` never clears one (`s_user.c` 1282-1284); the P10 side
  keeps the fingerprint of the introduction until the user is introduced again.
- **The other extensions ircu2 gates** (IRCv3 message tags on server links, `TAGMSG` (`TM`) to servers, relaying a
  remote `OPMODE +x` toward the user's server) are never sent by the gateway, whatever the setting, so
  `network_time` changes nothing yet. `ircd network sign` refuses `network_time = true` without `network_features`.
- **Inbound** every extension is accepted whatever the setting, as ircu2 accepts it: a tag prefix, a fingerprint after
  `+z` (from rules version 2 the P10 user's fingerprint in the mesh, which service members with
  `user.tls.fingerprint` read), a `TM` (delivered to mesh clients, never relayed back to P10).
- **Switching.** The settings are part of the signed config, so every gateway the link is handed to behaves the same,
  and the P10 side never changes behaviour with a handoff. A newly signed config switches them on the running link: it
  changes what is sent from then on, as ircu2 applies a `FEATURE` change to later sends; what the peer already has is
  not sent again.

Each P10 server gates its own output with its own `FEATURE NETWORK_FEATURES`, so in the recommended topology (the
services and other P10 servers behind one ircu2 hub) `network_features` only has to match what the gateway's direct
P10 peer parses.

**Pairing rule.** `[p10] network_features` must equal GNUWorld's `NEW_IRCU_FEATURES` and the P10 hub's `FEATURE
NETWORK_FEATURES`. GNUWorld's `NEW_IRCU_FEATURES` (`include/gnuworld_config.h`, undefined as shipped) is its
counterpart of `NETWORK_FEATURES`: it reads the fingerprint after `+z` in a `NICK` (`libircu/msg_N.cc`), and it turns
on cservice's `AC` updates, SASL and its network config (`CF sasl.*`, `mod.cservice/cservice.cc` `OnConnect`). A
mismatch does not show at the link but desyncs users:

- GNUWorld as shipped with `network_features = true`: it reads a TLS user's `+z _ <ip> <numnick>` as if `_` were the
  IP, registers the user under a wrong numeric and later cannot find it (`msg_Q> Unable to find client`).
- GNUWorld with `NEW_IRCU_FEATURES` and `network_features = false`: it takes the IP after a bare `+z` for the
  fingerprint and fails on the line (a protocol error, and the process stops).

## Gateway members

The P10 border runs on a **gateway member**: a member of role `gateway` in the signed config. It has **zero votes**
(it counts for rules activation like a leaf, but never for quorum), **no `address`** (nobody dials it by the signed
config; it dials its hubs) and **no `client_address`** (it is never suggested to Hydra clients), and it links to hubs
only. It holds no `[[service]]` grant. Gateway members exist only in a config with a `[p10]` table, which names the
one that carries the P10 link (`gateway`); others may be configured as standbys, and moving the link to one of them
is a new signed config. A gateway member runs `ircu3-gateway`, not the ircd (see above).

```toml
[[member]]
name = "gw1.undernet.org"   # its TLS certificate's SAN, as any member
id = 400
role = "gateway"            # votes 0; no address, no client_address
key_sha256 = "<64 hex digits>"   # or cert_sha256 (operating.md, "Pinning a member's certificate or key")

[[link]]                    # to hubs only, at least one
a = "gw1.undernet.org"
b = "hub1.undernet.org"
```

`ircd network sign` refuses a gateway member with votes, an address or a client address, without a link or linked to
a member that is not a hub, with a `[[service]]` grant, or in a config without a `[p10]` table; and a `[p10]` table
whose `gateway` is not a gateway member.

### Hub lease and isolation

At most one gateway holds a P10 link at any moment, also when the mesh splits or the link moves. The configured
gateway opens, accepts and keeps its P10 link only while a **hub lease** holds: a hub on its side of the mesh has
recently confirmed it, by echoing its beacons (the same lease that Hydra sessions use, `hydra_lease_ms`, 3 s by
default). A gateway cut off from every hub (its links to the hubs down, or the hubs it reaches split off) loses the
lease within `hydra_lease_ms`, closes its P10 link with `ERROR :Closing Link: … (No hub reachable)` and squits the
mesh's P10 server on its own side, so services see one clean `SQUIT` of the mesh. This happens before the rest of
the mesh drops the P10 side (which waits for the reachability timeout and the partition settle time), and no other
gateway links meanwhile: the config still names the isolated one. When a hub confirms it again it links again once
the lease has held without a lapse for `p10_lease_stable_secs` (15 s by default; the gate reports `lease_settling`
meanwhile), so a lease that comes and goes on a bad path does not turn into a `SQUIT` and a burst every few seconds.
A gateway that starts up waits the same time before its first link.

This deviates from IRCu, where a leaf cut off from its hub keeps whatever it links, services included: in ircu3 the
mesh's P10 server always sits on the side that has the hubs, or nowhere.

**Lag.** A hub's echo only proves that it heard the gateway's beacon by the time the beacon was *sent*, so a
confirmation is good for `hydra_lease_ms` from that send time. A hub echoes each beacon of a gateway (or leaf) it is
linked to as soon as it receives it, so a confirmation arrives one round trip after the beacon left, and the next
beacon follows a heartbeat later: the lease holds while the round trip between the gateway and a hub plus one
heartbeat stays under `hydra_lease_ms`, about 2.5 s of round trip at the defaults, whatever the reachability timeout
and however idle the hubs are. Steady lag of up to about 1.2 s each way costs nothing; at a 3 s round trip the lease
never holds while the gateway beacons at the heartbeat (idle beacons are good for longer, but the settle time keeps
the link closed through such short windows). A retransmission stall on a lossy path can lapse the lease once, which
closes the link; it reopens only after the settle time. Hydra primaries on leaves rest on the same lease: while it
lapses their commands wait, and a lapse longer than the isolation grace (8 s at the defaults) detaches them. Every server speaks mesh protocol 2
or later, which carries the immediate echoes (mesh-protocol.md).

A gateway whose link is cut while the hubs still hear it keeps the lease and redials as usual. A gateway process that
is frozen (stopped, swapped out) cannot close anything; its P10 peer drops the link after its ping timeout. Keep the
ircu2 `Connect` class `pingfreq` low on the P10 side if that matters.

`GET /state` and `GET /summary` report the gate as `p10_link`: `open` while the server may hold a P10 link, otherwise
the first condition that fails: `no_gateway` (no `[p10]` table, or none applied yet), `other_gateway` (the config
names another member), `no_hub`, `lease_settling` (the hub lease holds, but not yet for `p10_lease_stable_secs`),
`catching_up` (a restarted gateway that has not caught up with the mesh) or `handoff` (see "Moving the P10 link").

### Moving the P10 link

There is no automatic takeover: an administrator moves the link to another gateway member (a standby, with the same
`[[p10_link]]` entries for its own address) by signing a new config whose `[p10] gateway` names it.

1. Sign and propose the config naming the new gateway (`ircd network sign`, then propose it as any config).
2. The old gateway applies it, closes its link (`P10 gateway moved`); the P10 side leaves the mesh (`*.net *.split`).
3. The new gateway links only once it knows the old one has closed: the old gateway's beacons report that it has
   applied the config (the **handoff fence**). Until then its `[[p10_link]]` entries wait, and a P10 server that
   connects is refused (`P10 gateway handoff in progress`). The fence is also passed when the mesh has partitioned
   the old gateway off from every other hub and each of those hubs reports that it has applied the config (by then
   the old gateway's lease has lapsed, and no hub can confirm it under the old config); when it restarts instead, its
   new process has to report the config applied. A restarted gateway never links before it has caught up with the mesh (`Catching up with the
   mesh`).
4. The new gateway dials or accepts as configured, and both sides burst.

A move signed while the mesh is split waits for the heal when the old gateway is on the other side: it may still hold
the link there. A move away from a crashed gateway completes once the hubs partition it off (a few seconds). A move
signed before the previous one completed is safe too: the new gateway waits for every old gateway still fenced.

Once every hub has reported the move, the new gateway lifts the fence (a `P10HandoffDone` event): from then on a
split that puts the old gateway, or a hub, on the other side, or a restart of the old gateway, leaves the new
gateway's link alone. The fence stays while a hub of the config is down or cut off without the move; the new
gateway then keeps its link as long as the old one is known to have applied the move, and the fence is lifted when
that hub reports the move.

## Linking GNUWorld (or an ircu2 server)

1. **The signed config** names the gateway member and the mesh's P10 identity, in a `[p10]` table of the
   `network.toml` you sign with `ircd network sign` (all servers get it with the config):

   ```toml
   [p10]
   name = "mesh.testnet"              # the mesh's P10 server name (not a member's)
   numeric = 1                        # the gateway's P10 numeric, 0..=3072 (1 is "AB"); members follow it
   description = "ircu3 mesh"         # our SERVER line's description, at most 50 bytes
   gateway = "gw1"                    # the gateway member that links (moving it is a new config)
   # oper_class = "oper"              # the class P10 operators (+o) act with on the mesh (default "oper")
   uworld = ["services.testnet"]      # IRCu's U:lines: their ACCOUNT (AC) logins and KILLs apply
   servers = ["services.testnet"]     # the P10 server names allowed to link (masks; empty: any)
   uplinks = ["services.testnet"]     # the P10 servers the gateway may be directly linked to (one at a time)
   # network_features = false         # ircu2 FEATURE NETWORK_FEATURES for what the gateway sends (see below)
   # network_time = false             # ircu2 FEATURE NETWORK_TIME, only with network_features
   ```

   `uplinks` is required: 1 to 32 server names, each matching a `servers` mask when masks are given, and neither a
   member's name nor `name`. A directly connected P10 server that is not listed is refused (`Server not allowed`);
   servers behind it are checked against `servers` only. A server behind it that matches no mask is squit
   (`<uplink> is not allowed to hub for <name>`, as ircu2 answers a server its hub mask refuses) and operators get
   `P10 server <name> refused: <reason>`; the same goes for a juped server. The link stays up.

   `network_features` and `network_time` (both off by default) are the
   [compatibility gate](#compatibility-with-older-p10-servers) for P10 servers older than ircu2 `main`.

   The mesh's hidden host (`[settings] hidden_host`) should be the services' `hidden_host_suffix` without its leading
   dot (Undernet: `users.undernet.org`), so `+x` hosts agree on both sides.

   **Numerics.** The P10 side sees the mesh as a flat tree: the gateway is the server `name` with numeric `numeric`,
   and directly behind it every member that carries users (hubs, leaves and service members; not gateway members)
   is a P10 server of its own, named as clients see it (`hub1.<network>`, or the member's full name), with the numeric
   `numeric` plus its member id. Hydra sessions sit on one more server, `hydra.<name>`, numeric `numeric + 1023`, so a
   session whose primary moves between members does not move on the P10 side. With the example above (`numeric = 1`),
   member 1 is `2`, member 101 is `102`, and the Hydra server is `1024`. Every one of these numerics must be free on
   the P10 network; `ircd network sign` (and every server applying the config) refuses a config where:

   | Refusal | Why |
   | --- | --- |
   | `p10 numeric leaves no room for the Hydra server (numeric + 1023 above 4095)` | `numeric` above 3072 |
   | `p10 numeric of a member (numeric + member id) above 4095` | a member id too high for `numeric` |
   | `p10 numeric of a member (member id 0) is the gateway's numeric` | a member numbered 0 that carries users |
   | `p10 numeric of a member (member id 1023) is the Hydra server's numeric` | a member numbered 1023 that carries users |
   | `p10 name too long for the Hydra server's name (hydra.<name>)` | `hydra.<name>` over 63 bytes |
   | `p10 Hydra server name (hydra.<name>) is a member name`, `p10 uplink is the Hydra server's name` | name clashes |

   A P10 server that tries to link with one of these numerics or names is refused (`SQUIT … :Server exists`).

   Each user keeps one numnick (`YYXXX`) for as long as it stays on its server, whichever gateway links: the numnicks
   are part of the replicated state, so moving the gateway (below) renumbers nobody. A user that resumes its session
   on another member moves to that member's server: P10 sees a quit and a new user, as for an IRCu reconnect.

   **Splits.** A member that is only lagging or briefly cut off (the soft split, the first stage of a netsplit) shows
   nothing on the P10 side. When the mesh gives up on it (the `Netsplit`, the second stage) the gateway sends one
   `SQUIT` of that member's server, which takes its users along, as an ircu2 netsplit does. When it comes back its
   server links again as a netjoin (bursting `SERVER`, its users, their channels as that server's `BURST`,
   `END_OF_BURST`, `EOB_ACK`), as does
   the server of a member that joins the mesh while the link is up; the IRCu side's `MAP` then shows it neither
   bursting (`*`) nor awaiting an ack (`!`). A gateway that loses
   its hubs, or whose link closes, still drops the whole mesh from the P10 side with one `SQUIT`.
2. **The gateway's `gateway.toml`** gets the link. GNUWorld dials its uplink, so the border accepts it, here in plaintext
   (a private network; GNUWorld with `tls = yes` and a certificate is pinned with `tls = true` and `cert_sha256` or
   `key_sha256` instead):

   ```toml
   p10_listen = "0.0.0.0:4400"            # an ip:port of the border (a container: 0.0.0.0 or its address)

   [[p10_link]]
   name = "services.testnet"              # GNUWorld's "name"
   accept_from = ["172.16.0.0/12"]        # GNUWorld's address(es)
   password_file = "gnuworld.pass"        # GNUWorld's "password", first line, at most 20 bytes, chmod 600
   tls = false
   allow_plaintext = true
   autoconnect = false                    # GNUWorld dials
   ```
3. **GNUWorld's `gnuworld.conf`**: `uplink` = the border's address, `port` = the `p10_listen` port, `password` = the
   link password, `name` = the `[[p10_link]]` name (in the `[p10] servers` masks, `uplinks` and `uworld`), `numeric` = a numeric
   other than the mesh's, `tls = no` for a plaintext link.
4. Check: operators on any server see `Net junction: <the gateway's server name> services.testnet` and `Completed
   net.burst from services.testnet.`; `/LINKS` (as an operator) lists `services.testnet` behind the gateway, which
   shows as a mesh server one hop from its hubs; `/WHOIS X` names it. On the P10 side, `/MAP` shows `name` with the
   members' servers and `hydra.<name>` directly below it, and `/WHOIS` of a mesh user names its member's server.
   A login to X sets the mesh user's account network-wide (WHOIS `330`), and it stays for the session.

**SASL through the services** (`[sasl] backend = "p10"` on the ircds, operating.md
"[Choosing the SASL backend](operating.md#choosing-the-sasl-backend)") needs the P10 network config's `sasl.server` and
`sasl.mechanisms`, which cservice announces (`CF`) when it links, and answers the relayed `XQ … sasl:` queries
(`doXQSASL`). Both need GNUWorld built with `NEW_IRCU_FEATURES` and the gateway's `network_features` on. A stock
GNUWorld (`NEW_IRCU_FEATURES` undefined) sends no `CF`, so the `sasl` capability is not offered; logins with
`/msg X@<services> login` work as usual. Only GNUWorld `master` is supported; its P11 branch is not.

**XQUERY from service members.** A service member with `query.xquery` (service-members.md) can ask a services
server on the P10 side, e.g. mod.cservice's `ISUSER`: the gateway sends `XQ <server> service:<token> :<query>` from
that member's P10 server and relays every `XR` back to it. GNUWorld answers to the server the `XQ` came from, which
it knows from the burst; nothing needs configuring.

**Registration checks from ircu2 servers to service members (the iauth relay).** An ircu2 server's iauthd can send
its registration checks to a mesh service member, e.g. a dronescan service: configure iauthd-c's `iauth_xquery` with
the member's client-visible server name (as shown on the P10 side, e.g. `dronescan.example.net`). ircu2 sends
`XQ <member> iauth:<routing> :<query>` to the gateway, which passes the line unchanged to the member as a
registration check and sends each answer (`OK`, `NO`, `MORE`, `AGAIN`) back as `XR <server> iauth:<routing>
:<answer>` from the member's P10 server, which ircu2 hands to iauthd. `OK` and `NO` end the check. Only a service
member whose grant holds `query.answer` and that a `[[registration.check]]` of the signed config names answers;
any other target, and a member that cannot be reached, gets ircu2's `402 * :Server has disconnected` at once (ircu2
does not pass a numeric to iauthd, so iauthd still ends that check at its own timeout, as for a lost query). The
member is told when the check is over: when iauthd sends `DISCONNECT` (the client left), when the client registers
(the ircu2 server introduces a user with the check's IP and nick), when the ircu2 server leaves the P10 side, or
after 10 minutes without an answer. See operating.md
"[Registration checks](operating.md#registration-checks)".

For an **ircu2 server**, the same `[p10]` table (the ircu2 hub in `uplinks`) and an entry with `address` (dialled) or
`accept_from`; on the ircu2
side a `Connect` block for `<p10.name>` with the same password (and `hub = "*"`), and `UWorld { name = "<p10.name>"; }`
so that the ircu2 network accepts the mesh's account logins.

## Trying it on the test network

`just irc-up` starts a Docker test network with gateway members when `IRCU3_GATEWAY=<n>` is set (`gw1` carries the
link, the others are standbys), signs the `[p10]` table into its config and writes what GNUWorld needs to
`tests-output/irc-up/gateway/`; `contrib/gnuworld-link/scripts/harness-link.sh` links a GNUWorld to it.
`IRCU3_P10_NETWORK_FEATURES=1` turns `network_features` on, for a GNUWorld image built with
`GNUWORLD_NEW_IRCU_FEATURES=1`. See
[testing.md](testing.md#a-p10-gateway-on-the-test-network) and [contrib/gnuworld-link](../contrib/gnuworld-link/README.md).
