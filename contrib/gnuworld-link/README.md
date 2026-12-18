# GNUWorld link to the ircu3 P10 border

GNUWorld (Undernet services: X/cservice, UWorld/ccontrol, C/openchanfix,
E/dronescan, debug) plus its Postgres, in Docker. It
links to the ircu3 mesh's P10 border (design: `docs/design/p10-border.md`),
which the gateway member's `ircu3-gateway` process hosts. Until the gateway
listens, GNUWorld connects, fails, and retries every 10 s
(`auto_reconnect = yes`).

Adapted from `undernet-development-env` (`Dockerfile.gnuworld`,
`etc/gnuworld/*.conf`, `dbinit/`, `scripts/`). That repo is not modified.
The gnuworld source comes from `GNUWORLD_SRC`, default `../../../gnuworld`
(i.e. `~/Code/gnuworld`): the `gnuworld` submodule of
undernet-development-env is not checked out. The reference GNUWorld is its
`master` branch, which speaks P10; its P11 work-in-progress branch is not
supported. Build an image of master under its own tag, e.g.

```sh
docker compose build --build-arg GNUWORLD_NEW_IRCU_FEATURES=0   # GNUWORLD_SRC=<master checkout>
```

or with `GNUWORLD_NEW_IRCU_FEATURES=1` for `NEW_IRCU_FEATURES` (item 6
below). The build only reads the source tree.

Run it against the Docker daemon the ircu3 network runs on (`DOCKER_CONTEXT`
or `DOCKER_HOST`). Everything here has the private `ircu3-gw` prefix
(`GW_PROJECT` changes it). It never changes the `ircu3-<run_id>` containers or
network.

## What runs

| Thing | Name |
|---|---|
| Compose project | `ircu3-gw` |
| Postgres container | `ircu3-gw-db` (`postgres:17-trixie`), published on VM `127.0.0.1:35432` |
| GNUWorld container | `ircu3-gw-gnuworld` (image `ircu3-gw/gnuworld:latest`) |
| Postgres volume | `ircu3-gw-pgdata` |
| Private network | `ircu3-gw-net` (db + gnuworld) |
| External network | `ircu3-<run_id>` (`IRCU3_NET`): the test network, gnuworld joins it and never changes it |
| BuildKit caches | `ircu3-gw-gnuworld-work-v1`, `ircu3-gw-gnuworld-ccache-v1` |
| Logs | `./logs/` on the Mac = `/gnuworld/log` in the container |

Databases (user/pass `cservice`/`cservice`): `cservice`, `ccontrol`,
`chanfix`, `dronescan`, `local_db`. The cservice Admin user (id 1, password
`temPass2020@`) gets IP restrictions for `172.16.0.0/12`, `10.0.0.0/8` and
`192.168.0.0/16`, so it can log in from Docker bridge networks. The init runs
only on an empty `ircu3-gw-pgdata` volume. In `dronescan` the harness account
`alice` is a user with access 1000, so alice administers E.

mod.dronescan (E) reports to `GW_DS_CONSOLE` (default `#ds.console`). Its
join-flood check only reports unless `GW_DS_GLINE=1`, which sets
`jcGlineEnable` so it G-lines as configured (`jcGlineLength`, `jcGlineReason`).

## Up / down

```sh
cd ~/Code/ircu3/contrib/gnuworld-link
export DOCKER_CONTEXT=colima-rekey

docker compose up -d --build              # db, then gnuworld once db is healthy
docker compose up -d db                   # Postgres only
docker compose ps
docker compose restart gnuworld           # re-render the conf after changing env/templates
docker compose stop gnuworld              # stop GNUWorld, keep db
docker compose down                       # remove both containers + ircu3-gw-net (keeps data)
docker compose down -v                    # also delete ircu3-gw-pgdata (DB re-initialised next up)
```

`docker compose` takes the project name `ircu3-gw` from the `name:` key in
the compose file. Add `-p ircu3-gw` if you run it from elsewhere with `-f`.
`down` only removes this project's resources. The external test network is
left alone.

If the test network was recreated with a new run id, set it before `up`:
`IRCU3_NET=$(docker network ls --format '{{.Name}}' | grep '^ircu3-' | head -1)`.

## Linking to a `just irc-up` gateway

`just irc-up` with `IRCU3_GATEWAY=1` (or `2` for a standby to move the link
to) starts a test network with gateway members `gw1`, `gw2`, … that accept
`services.testnet` in plaintext on port 4400, signs the `[p10]` table into its
config and writes `tests-output/irc-up/gateway/gnuworld.env`: the run's Docker
network, `gw1` and its port, the link password (drawn per run) and the server
name. `scripts/harness-link.sh` starts this directory's Postgres and GNUWorld
next to any other GNUWorld, under a compose project named after the run
(`gwlink-<run id>`: containers `gwlink-<run id>-db` and
`gwlink-<run id>-gnuworld`, its own volume, network and `logs-gwlink-<run id>/`),
from the existing image (nothing is built):

```sh
# in the repository root, with the Docker daemon the network runs on
IRCU3_GATEWAY=1 just irc-up                    # a stock GNUWorld (NEW_IRCU_FEATURES undefined)
IRCU3_GATEWAY=1 IRCU3_P10_NETWORK_FEATURES=1 IRCU3_SASL=p10 just irc-up   # one built with it: SASL to X
# in another shell
cd contrib/gnuworld-link
GNUWORLD_SRC=<master checkout> GW_IMAGE=<master image> \
    scripts/harness-link.sh up ../../tests-output/irc-up/gateway/gnuworld.env
scripts/harness-link.sh logs ../../tests-output/irc-up/gateway/gnuworld.env
scripts/harness-link.sh down ../../tests-output/irc-up/gateway/gnuworld.env   # before stopping irc-up
```

GNUWorld joins the run's network, so remove it (`down`) before `irc-up` tears
the network down. `GW_IMAGE`, `GW_DB_PORT` (default 35433), `GW_LOG_DIR` and
`GW_PROJECT` override the defaults.

## Logs

Live stdout (gnuworld runs with `-c`, so it stays in the foreground and its
console goes to stdout; the render step prints the uplink it will use):

```sh
DOCKER_CONTEXT=colima-rekey docker logs -f ircu3-gw-gnuworld
DOCKER_CONTEXT=colima-rekey docker logs -f ircu3-gw-db
```

Log files. GNUWorld is started with `-d /gnuworld/log/debug.log -l
/gnuworld/log/socket.log`; cservice writes `admin.log` and `cs.log` there,
and chanfix writes `chanfix-admin.log` and `chanfix-debug.log`. The directory
is bind-mounted to `./logs`, so both of these work:

```sh
# on the Mac
tail -F ~/Code/ircu3/contrib/gnuworld-link/logs/socket.log
tail -F ~/Code/ircu3/contrib/gnuworld-link/logs/debug.log

# inside the container
DOCKER_CONTEXT=colima-rekey docker exec ircu3-gw-gnuworld tail -F /gnuworld/log/socket.log
DOCKER_CONTEXT=colima-rekey docker exec ircu3-gw-gnuworld tail -F /gnuworld/log/debug.log
```

`socket.log` is the raw P10 traffic in both directions, and is empty until a
link is made. `debug.log` is the core and module log, including the
connection attempts.

Some module logs use paths relative to the working directory and stay in
`/gnuworld/bin`: `CommandsLog.Log`, `dronescan-event.log`, `spam-action.log`
and `jf-*.log` (the last from the installed `/gnuworld/bin/logging.properties`).
Read them with `docker exec ircu3-gw-gnuworld tail -F /gnuworld/bin/<file>`.

While nothing listens on the uplink, every retry (10 s) rebuilds the server
and reloads all modules, which adds about 20 KB to `debug.log`. Stop the
container (`docker compose stop gnuworld`) when you are not testing.

The rendered config is in the container:
`docker exec ircu3-gw-gnuworld cat /gnuworld/etc/gnuworld.conf`.

## Settings (env, or a `.env` next to the compose file; see `.env.example`)

| Variable | Default | Meaning |
|---|---|---|
| `GW_UPLINK_HOST` | `leaf1` | Border to dial: the gateway container's DNS alias on the test network (a harness leaf made a gateway member, `Topology::set_gateway`, which runs `ircu3-gateway`) |
| `GW_UPLINK_PORT` | `4400` | The gateway's `p10_listen` port (4400 is the ircu2/undernet-dev server port) |
| `GW_UPLINK_PASSWORD` | `gnuworld-link-dev` | Link password GNUWorld sends in `PASS` |
| `GW_TLS` | `no` | `yes` makes GNUWorld dial with TLS (a self-signed cert is generated into `/gnuworld/etc/certs/services.{pem,key}` on first start) |
| `GW_SERVER_NAME` | `services.testnet` | GNUWorld's P10 server name |
| `GW_NUMERIC` | `51` | GNUWorld's P10 server numeric (base64 `Az`). 51 is Undernet's usual services numeric |
| `GW_SERVER_DESC` | `ircu3 test services` | SERVER line description |
| `GW_HIDDEN_HOST_SUFFIX` | `.users.undernet.org` | Must equal the mesh's `NetSettings.hidden_host` |
| `IRCU3_NET` | `ircu3-a53c55df` | Dev network to join (external) |
| `GNUWORLD_SRC` | `../../../gnuworld` | gnuworld source: build context and SQL schema |
| `GW_DB_PORT` | `35432` | Postgres on VM loopback |

Templating: `etc/gnuworld/*.conf` is mounted read-only at
`/gnuworld/etc-template`. At container start `scripts/render-and-run.sh`
replaces each `@@GW_*@@` with the variable's value, writes the result to
`/gnuworld/etc`, refuses to start if a placeholder is left, and then runs the
stock entrypoint. `GW_SERVER_NAME` also fills cservice's `w_server` and
`chanfix_servername` and openchanfix's `chanServName`. To change a value, set
it and `docker compose up -d gnuworld` (env changes recreate the container).
After a template edit, `docker compose restart gnuworld` is enough.

## What the ircu3 side must match

1. **Signed network config, `p10` table** (`core::p10::P10Config`):
   ```toml
   [[member]]
   name = "leaf1"
   id = 101
   role = "gateway"              # votes 0; no address, no client_address
   cert_sha256 = "…"

   [[link]]
   a = "hub1"                    # a gateway links to hubs only
   b = "leaf1"

   [p10]
   name = "mesh.testnet"         # the mesh's own P10 name, not services.testnet
   numeric = 1                   # anything 0..=4095 except 51 (GW_NUMERIC)
   description = "ircu3 mesh"
   gateway = "leaf1"             # the gateway member that hosts the border
   uworld = ["services.testnet"] # GW_SERVER_NAME: lets X's ACCOUNT/OPMODE/CLEARMODE/KILL apply
   servers = ["services.testnet"] # accepted P10 server names (or a mask; empty = any)
   uplinks = ["services.testnet"] # the P10 servers the border may be directly linked to
   ```
   The mesh numeric must differ from `GW_NUMERIC` (51). The border refuses a
   foreign `SERVER` with its own numeric or name, and a directly connected
   server that is not in `uplinks`. GNUWorld's jupes and fake
   servers use other numerics, so leave room for them in `servers` (a mask
   such as `*.testnet`) if you jupe.
2. **The gateway's `gateway.toml`** (the gateway member runs `ircu3-gateway`,
   not the ircd; see `docs/gateway.md`):
   - `p10_listen = "0.0.0.0:4400"` (set `GW_UPLINK_PORT` to match)
   - `[[p10_link]]` with `name = "services.testnet"`, `accept_from` the dev
     network's range, `tls = false` and `allow_plaintext = true` (or
     `tls = true` together with `GW_TLS=yes` and `cert_sha256` of the cert in
     `/gnuworld/etc/certs/services.pem`)
   - the password `gnuworld-link-dev` in its `password_file`
   - `autoconnect = false`: GNUWorld dials in.
3. **Reachability**: the gateway listens on the test network interface (not
   only loopback) at that port. GNUWorld dials `leaf1:<port>` over `IRCU3_NET`.
   Nothing needs publishing to the host. The gateway takes no IRC clients:
   connect clients to the other members.
4. **Hidden host**: the mesh `hidden_host` must equal `.users.undernet.org`,
   or change `GW_HIDDEN_HOST_SUFFIX`.
5. **Handshake**: GNUWorld sends `PASS :<password>`, then
   `SERVER services.testnet 1 <start> <now> J10 Az]]] +s6 :ircu3 test services`
   (`src/server_connection.cc`, master speaks P10), and the border answers
   with `J10`. The `+s` flag marks it as a service.
6. **`[p10] network_features` = GNUWorld's `NEW_IRCU_FEATURES`**
   (`include/gnuworld_config.h`, undefined as GNUWorld ships). The image's
   build argument `GNUWORLD_NEW_IRCU_FEATURES` (0, the default, or 1) sets it;
   the gateway's `[p10] network_features` must be the same (`just irc-up`:
   off unless `IRCU3_P10_NETWORK_FEATURES=1`), and `harness-link.sh` refuses an
   image whose label says otherwise. A mismatch desyncs TLS users (`+z` with
   or without the fingerprint argument, `libircu/msg_N.cc`).
7. **SASL** relayed by the gateway needs `NEW_IRCU_FEATURES`: only then does
   cservice announce `sasl.server` and `sasl.mechanisms` (`CF`) and answer the
   relayed `XQ ... sasl:` queries. With a stock build log in with
   `/msg X@services.testnet login <account> <password>`.
