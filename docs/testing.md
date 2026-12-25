# Testing

## Layers

1. **Unit and property tests** in each crate (`crates/core/tests/convergence.rs` and `channels.rs`,
   `crates/irc/tests/diff_roundtrip.rs`, ...). Run with `just test`.
2. **Simulator suites** (`ircu3-sim`, `crates/sim/tests/`): a seeded `ChaCha8Rng` world hosts real
   `irc::Server`s (each wrapping a `Node`) with virtual time, link faults and simulated IRC clients.
   Every seed runs twice and the trace hashes must match, so a nondeterministic run fails.
3. **Scenarios** (`ircu3-scenarios`, `crates/scenarios/tests/`): written once against the
   `Network` trait and run on two backends:
   - sim: `SimBackend`, one run per seed;
   - Docker: `DockerBackend`, real `ircd` containers driven through the Docker API, with faults
     injected from outside (`iptables` partitions, `tc netem` delay, `docker kill`/`pause`).

Scenarios: `converge`, `partitions`, `crashes`, `mixed_version` (rules activation of an unreleased next
version), `channels` (convergence and split takeover), `irc` (real IRC clients chatting across
servers, split/heal reconciliation, SASL and TLS), `parity` (IRCu parity end to end), `docker_adversarial` and `seed_join` (a leaf without
`network.toml` joining from its seeds, then restarting from its cache; both Docker only).

Prerequisites for Docker: run `just preflight` (prints `PREFLIGHT OK`) and `just docker-build`.

**Frozen formats.** Golden known-answer tests pin every encoding of rules version 1: the empty state and its hash,
every payload variant (`Probe` to `ServiceAct`), the user mode changes, the event envelope, a state with every field
set (the P10 side and S-lines included) as postcard and named MessagePack (`crates/core/tests/fixtures/state.*`), the
signed network config with every field set and its signature (`netconfig.rs` `config_encoding_is_frozen`), the remote
query payloads, and the hot-reload blobs (`crates/host/tests/fixtures/handover-v1.bin`,
`crates/irc/tests/fixtures/handover.bin`). A failing golden test means a released format changed: add a new rules
version (or handover format) instead of updating the golden.

## Running

```sh
just test                # everything on the sim backend, default seed counts
just test-full           # then sim + scenarios in release, SIM_SEEDS=1000 (CI)
just lag-full            # the lag suites with 50 seeds, in release (slow, manual)
just test-control        # host and ircd suites built with the test-control feature
just sim-nightly         # SIM_SEEDS=10000, SIM_SEED_BASE from the clock
just docker-test-quick   # scenarios on Docker, 3 hubs + 2 leaves
just docker-test-full    # scenarios on Docker, 5 hubs + 10 leaves
```

With `IRCU3_DOCKER=1` a scenario runs on Docker first and then on a few sim seeds.

## Dev credentials (test networks, `just irc-up`, scenarios)

Test-only; never reuse them.

- SASL accounts live in **`policyd`** (`crates/harness/src/policyd.rs`, `src/bin/policyd.rs`), the fake policy
  service: every Docker test network (`DockerCluster`, scenarios, `just irc-up`) runs one `policyd` container
  (network alias `policyd`, from the same image) and renders `[policy]` (`https://policyd:8443/irc`, its
  certificate pinned) into every member's `node.toml`, so SASL takes the production path.
  With `IRCU3_POLICY=cservice-api` the real cservice-api takes policyd's place, with the same accounts and two more
  (see "cservice-api as the policy service" below).
  It speaks cservice-api's wire format (`/irc/v1/sasl`, `/irc/v1/info`) over mutual TLS 1.3: a caller's certificate
  must be one of the topology's members (pinned as in the signed config). It decodes SASL as GNUWorld does: PLAIN
  needs a non-empty authzid (`alice\0alice\0pw`; clients send that), with TOTP the password's last space-separated
  token is the code; EXTERNAL needs `<username> [<code>]` and the account's certificate.
  - `alice` / `alice-secret` (id 1), `bob` / `bob-secret` (2), `carol` / `carol-secret` (3);
  - `dave` / `dave-secret <code>` (4): TOTP (RFC 6238, SHA-1, 30 s, 6 digits) with base32 secret
    `JBSWY3DPEHPK3PXP` (`TEST_TOTP_SECRET`), e.g. `oathtool --totp -b JBSWY3DPEHPK3PXP`;
  - `eve` / `eve-secret` (5): suspended, always denied.
  - Test control on plain HTTP port 8444 (published on the host's loopback, `DockerCluster::policyd_control_url`):
    `POST /_script` `{"delay_ms": 3000}`, `{"status": 503, "times": 2}`, `{"hang": true}` (`{}` clears), and
    `GET /_requests` (request id, server, nick, mechanism, username, outcome, reason, caller fingerprint).
  - Run one by hand: `cargo run -p ircu3-harness --bin policyd -- --config policyd.toml` (`PolicydConfig`: `listen`,
    `control_listen`, `cert`, `key`, `pins`, `[[account]]` with `name`, `id`, `password`, `cert_sha256`,
    `totp_secret`, `suspended`, `oper_class`, `oper_scope`).
- The policy service is the only SASL backend: `[[account]]` in `node.toml` is removed (ircd refuses a `node.toml`
  that has it, naming `[policy]`). A topology without a policy service (`Topology::set_policy(None)`, e.g.
  `just ircu2-diff`'s single node) renders no SASL backend, so ircd offers no `sasl` capability (as ircu2 without
  its SASL server). ircd's whole-runtime tests (`crates/host/src/runtime/tests`, `tls.rs`) run SASL through
  `PolicyAuth` against `crates/host/src/policy/fake.rs`, an in-process fake on the same wire (a loopback `http://`
  sidecar endpoint, `policy_auth(vec![FakeAccount::new("alice", "wonderland")])`); the simulator answers SASL from
  its own deterministic table (`WorldOptions::accounts`, `DEFAULT_ACCOUNTS`, the same as `TEST_ACCOUNTS`).
- Operator (`[[oper]]`): `/OPER admin admin-secret` from any host gives class `oper` (the default
  class of the signed network config: IRCu's global operator privileges, network-wide; `TEST_OPER`,
  `TEST_OPER_CLASS`). The harness signs no `[oper_class.*]`, so the defaults `helper`, `oper` and `admin` apply; a
  scenario that needs other classes signs a config with them (`NetworkAdmin::config`, then edit `oper_classes`).
- Services' operator grants: a policyd account may carry `oper_class` and
  `oper_scope`; a PLAIN login to it makes the user an operator of that class (`set.oper`). The harness's accounts
  carry none.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SIM_SEEDS` | Seeds per sim suite or scenario; overrides every default below |
| `SIM_SEED_BASE` | First seed (default 0) |
| `IRCU3_DOCKER` | `1` runs scenarios on the Docker backend |
| `IRCU3_TOPOLOGY` | `quick` (default), `full`, or `gateway`: quick plus two gateway members `gw1` and `gw2` (no clients; for the gateway scenarios, see "P10 gateway in Docker") |
| `IRCU3_IMAGE` | Image for the Docker backend (default `ircu3:test`) |
| `IRCU2_DIR` | ircu2 source tree `just ircu2-diff` builds its Docker image from (default `../ircu2`) |
| `IRCU2_IMAGE` | Tag of that image (default `ircu2:diff`) |
| `IRCU3_IRCU2_IMAGE` | The ircu2 image of `gateway_ircu2`; the suite runs only when it is set (`just gateway-ircu2` builds it from `IRCU2_DIR` and sets it), see "P10 gateway against ircu2" |
| `IRCU3_SOAK_SEED` | Seeds of `gateway_ircu2`'s soak phase, comma-separated (default `1,2`: one seed that sets `+D`, one that drops the link), see "Soak" under "P10 gateway against ircu2" |
| `IRCU3_SOAK_OPS` | Operations per soak seed (default 200; `0` skips the soak) |
| `IRCU3_SOAK_ONLY` | `1` runs only the link and the soak phase of `gateway_ircu2` |
| `IRCU3_UPGRADES` | Upgrades of the `upgrade_under_load` scenario (default 100 with `IRCU3_TOPOLOGY=full`, else 10; it always runs the quick topology) |
| `DOCKER_CONTEXT` | Without `DOCKER_HOST`, the Docker backend talks to this CLI context's daemon (as `docker` does; e.g. `colima-rekey`) |
| `IRCU3_RELEASE_IMAGE` | Image for the release-build probe in `docker_adversarial` (default `ircu3:release`) |
| `IRCU3_POLICY` | The Docker clusters' SASL policy service: `policyd` (default) or `cservice-api` (Postgres, Redis and the real cservice-api per cluster; see "cservice-api as the policy service") |
| `IRCU3_CSAPI_IMAGE` | The cservice-api image (default `ircu3-csapi:test`, `just csapi-build`) |
| `IRCU3_CSAPI_PINS` | Where cservice-api's member pins come from in the cservice_api suite: `chain` (default; the signed network config, fetched from the members) or `static` (`irc.member_pins`) |
| `CSERVICE_API_SRC` | cservice-api checkout `just csapi-build` builds from (default `../cservice-api`) |
| `IRCU3_CCONTROL` | `1` runs the opt-in real-ccontrol suite (`crates/scenarios/tests/ccontrol.rs`, "Registration checks against real ccontrol") |
| `IRCU3_GNUWORLD_IMAGE` | GNUWorld image of that suite (default `ircu3-gw/gnuworld:latest`, built by `contrib/gnuworld-link`) |
| `IRCU3_GNUWORLD_SRC` | gnuworld source tree whose `doc/*.sql` initialise that suite's database (default `~/Code/gnuworld`) |
| `IRCU3_HOST_IP` | Address published ports are reached on (default `127.0.0.1`). The harness sets no `admin_token`, so the admin API is unauthenticated and is bound to loopback unless this is set, in which case it binds all interfaces |
| `IRCU3_ARTIFACTS_DIR` | Where failure artifacts go (default `tests-output/`) |
| `IRCU3_UI_PORT` | Port of the `just irc-up` admin UI (`ircu3-admin` in-process) and fault control (default 8090) |
| `IRCU3_UI_BIND` | Listen address of the `just irc-up` admin UI (default 127.0.0.1; no sign-in, trusted networks only) |
| `IRCU3_ADMIN` | `ro` (default): the `just irc-up` admin UI is read-only; `rw`: it may change things (manual testing) |
| `IRCU3_ADMIN_KEY` | Path of a network admin secret key file (`ircd network keygen --out`, mode 0600) used instead of a fresh random key per run, so configs for a running network can be signed by hand (e.g. to add a server outside Docker) |
| `IRCU3_DASHBOARD_MODE` | `one` (default): the `just irc-up` admin UI talks to one node and draws the whole mesh from its beacon digests; `all`: the harness also polls every node (and every extra node) directly and shows their own views on the Diagnostics page |
| `IRCU3_DASHBOARD_NODE` | The node the admin UI talks to (default `hub1`; may name an `IRCU3_EXTRA_NODES` entry) |
| `IRCU3_EXTRA_NODES` | Servers outside Docker for the `just irc-up` admin UI: `name=http://host:port[,…]` (admin API base URL, e.g. via an SSH tunnel) |
| `IRCU3_CERT_DIR` | Directory of stable per-member mesh certificates (`<name>.crt`/`<name>.key`, generated there on first use, 10-year validity) so fingerprints survive `irc-up` restarts — needed when a server outside Docker pins them |
| `IRCU3_PORT_BASE` | Fixed host ports instead of ephemeral ones: member *i* (topology order) gets plaintext base+*i*, TLS base+30+*i*, admin base+1500+*i*; `6667` gives hub1 6667/6697/8167 (at most 30 members). With `IRCU3_SERVICE`, hub *i*'s mesh port is published at base+60+*i* (without a port base at 30700+*i*); a gateway member's `p10_listen` port at base+150+*i* (ephemeral without a port base) |
| `IRCU3_WS_PORTS` | `1` adds two WebSocket client listeners (`[[port]]` with `websocket = true`) on every leaf: WebSocket over TLS on container port 6443 and plain WebSocket on 6080. With `IRCU3_PORT_BASE` they are published at base+90+*i* (WSS) and base+120+*i* (WS) for member *i* |
| `IRCU3_TAP` | `just irc-up` configures a member `tap` (leaf, no votes, id 1000) linked only to the named hub, tracing every mesh frame and connection step; its container is created but not started (readiness waits skip it). `just s2s-tap` starts it, shows its whole join (connect, TLS handshake, `Hello`, initial sync) and stops it on Ctrl-C |
| `IRCU3_SERVICE` | `just irc-up` adds a service member of this name (e.g. `x.testnet`) for a service process run outside Docker on `ircu3-service`: role `service`, no votes, id 1001, linked to every hub, with a `[[service]]` grant in the signed config; no container. See "An external service against `just irc-up`" |
| `IRCU3_SERVICE_SCOPES` | That member's scopes, comma-separated (default `pseudo,server.notice,channel.mode,channel.opmode,channel.clearmode,wallops`; empty: none) |
| `IRCU3_SERVICE_NICKS` | The nick globs its pseudo-users may take, comma-separated (default `*`) |
| `IRCU3_GATEWAY` | `just irc-up` adds this many gateway members (1 to 9; default none), `gw1` carrying the P10 link, the others standbys. See "A P10 gateway on the test network" |
| `IRCU3_P10_NETWORK_FEATURES` | `just irc-up` with a gateway: `1` signs `[p10] network_features = true`, for a GNUWorld built with `NEW_IRCU_FEATURES`; default off, for GNUWorld as shipped |
| `IRCU3_SASL` | `just irc-up`: `p10` renders `[sasl] backend = "p10"` on every ircd instead of the policy service, so SASL logins are relayed to the P10 services through the gateway (needs `IRCU3_GATEWAY`); `policy` (default) keeps policyd |
| `IRCU3_MAX_RULES` | `just irc-up`: every node runs rules up to this version and `irc_up` waits until it is active, (default: the released default). An unreleased version also renders `[test] allow_unreleased_rules` (test-control image only) |
| `IRCU3_HIS` | `just irc-up` runs IRCu's head-in-sand defaults (no `[his]` table: MAP and LINKS hidden from non-operators, server names hidden in WHOIS and WHO, remote queries operator-only), as an IRCu network does; `off` renders `[his]` all off, as the automated topologies always do, for debugging (default `on`) |
| `IRCU3_TRACE_FRAMES` | `1` makes `ircd` (`test-control` builds only) log every mesh frame and connection step (`Connect`, `TlsHandshake`, `HandshakeFailed`, `LinkUp`, `LinkDown`) to stderr, tracing target `ircu3::s2s`, like `trace_frames = true` in `node.toml` |
| `IRCU3_TRACE_FULL` | `1` makes those traces show snapshot chunk data in full instead of summarised |

## Nextest

`.config/nextest.toml` puts every `ircu3-scenarios` test in a `docker` group with `max-threads = 1`,
because nextest cannot filter on the environment and only Docker runs need serialising. In sim
mode each test already runs its seeds in parallel threads. The default profile terminates a test
after 10 slow periods of 60 s.

## Reproducing a failure

A sim failure panics with the seed:

- scenarios: `SCENARIO FAILURE scenario=<name> backend=sim seed=<n>`
- sim suites: `SIM FAILURE seed=<n> suite=<name>`

Rerun exactly that seed, e.g.

```sh
SIM_SEEDS=1 SIM_SEED_BASE=<n> cargo nextest run -p ircu3-scenarios --test partitions <name>
```

Docker failures print `backend=docker run_id=<id>`; each member's logs and state, the fault schedule and `audit.json` are written to `tests-output/<run_id>/`.

## Test-control

The `ircd` cargo feature `test-control` compiles in the mutating admin endpoints `POST /inject`,
`GET /audit`, `POST /clock`, `GET /clients`, `GET`/`POST /trace` (mesh frame and connection
tracing, also the `node.toml` key `trace_frames`) and `POST /links/drop` (closes a node's mesh
links, `{"peer":"<member>"}` or all, so that they are dialled again; `just s2s-tap <node>
--reconnect` uses it). `just docker-build` builds `ircu3:test` with it;
the scenarios need it. A release build (`docker build -f docker/Dockerfile -t ircu3:release .`)
leaves them out, and `docker_adversarial` checks they answer 404.

## IRC scenarios

`crates/scenarios/tests/irc.rs` drives real IRC connections (`ircu3-harness` `irc_client`) through
`Ctx`: on the sim backend the clients are simulated and attach to the simulated servers; on Docker
they connect over TLS to the published ports. Channel mutations in `channels.rs` use `inject` with
the channel `InjectOp`s instead, so they need `test-control` on Docker.

## ircu2 cross-check

`just ircu2-diff` runs one scripted client session (four clients: registration, user and channel modes, messaging,
queries, error numerics, the commands ircu3 does not port, operator commands) against a single ircu2 and a single
ircu3 node and diffs the two servers' normalized output (harness bin `ircu2_diff`, script and
normalization in `crates/harness/src/parity_diff.rs`):

```sh
DOCKER_CONTEXT=colima-rekey IRCU2_DIR=../ircu2 just ircu2-diff
```

It builds ircu2's Docker image (`runtime-tree` target of ircu2's `Dockerfile`; `IRCU2_IMAGE`, default `ircu2:diff`),
starts it with `contrib/ircu2-diff/ircd.conf` (one server, IRCu's defaults but `NODNS`, `CONFIG_OPERCMDS`, the test
network's name and HIS names, a flood-exempt class and the harness operator), starts the ircu3 node natively from
`ircu2_diff render` (the test topology's `hub1` alone, IRCu's head-in-sand and IPcheck defaults, loopback
ports 36667/36697/37000/38080), and writes `ircu2.txt`, `ircu3.txt` and `diff.txt` to `tests-output/ircu2-diff/`.
Server names, descriptions, IPv4 addresses, Unix times, build and date texts are replaced by placeholders, so what
remains are behavioural differences; [ircu-differences.md](ircu-differences.md) lists the intended ones.

## docker_adversarial

Docker only; every test returns immediately unless `IRCU3_DOCKER=1`:

```sh
IRCU3_DOCKER=1 IRCU3_TOPOLOGY=full cargo nextest run -p ircu3-scenarios --test docker_adversarial --test-threads 1
```

It covers `docker pause` of a hub under load, a partition combined with 200 ms delay, a rolling
restart of every node, a peer with an unpinned certificate (refused), the admin API on the release
image and with malformed input, and hostile IRC clients. The release probe builds `ircu3:release`
if it is missing. The flood throttle (see [flood control](ircu-differences.md#flood-control)) has two: `irc_flooder_is_throttled_not_killed`
(a client writing 66 KB of lines at once is paused, not closed `Excess Flood`, and a neighbour on the
same server is served meanwhile) and `irc_third_paused_connection_from_one_ip_is_killed` (three
slowloris-style connections from one address park a partial line over the limit; the third is closed
`Excess Flood` by `max_throttled_per_ip`; `GET /clients` lists the paused ones with `read_paused`).
Both run on a quick topology too:

```sh
IRCU3_DOCKER=1 cargo nextest run -p ircu3-scenarios --test docker_adversarial --test-threads 1 throttled paused
```

## cservice-api as the policy service (opt-in)

With `IRCU3_POLICY=cservice-api` the Docker clusters use the real cservice-api (Undernet's CService API, the
`[policy]` backend in production) instead of `policyd` (`crates/harness/src/csapi.rs`):

- **Image**: `just csapi-build` builds `ircu3-csapi:test` (`IRCU3_CSAPI_IMAGE`) with `contrib/cservice-api/Dockerfile`
  (golang 1.25, the host's architecture) from a cservice-api checkout, `CSERVICE_API_SRC` (default `../cservice-api`;
  it needs the IRC server API, `internal/irc`, branch `feat/irc-sasl`).
- **Per cluster**: three more containers on the run's network, removed with the cluster like the others:
  `postgres:15-alpine` (alias `csapi-db`), `valkey/valkey:7.2-alpine` (`csapi-redis`, cservice-api's throttle) and
  cservice-api (`cservice-api`), none published (the harness pulls no image: `docker pull` the first two once). cservice-api gets `/etc/cservice-api/config.yml`: its IRC listener
  on 8443 with mutual TLS (`irc.auth_mode: mtls`), a fresh certificate the members pin (`[policy]` is
  `https://cservice-api:8443/irc` with its `server_cert_sha256`), the member pins (below), `irc.oper_grants` mapping
  admin level 1000 to class `oper` (scope `global`), mail and telemetry off, and a per-IP throttle limit high enough
  for test clients that all come from the Docker host.
- **Member pins**: by default every member's mesh certificate in `irc.member_pins`. When the topology gives the
  members a `network_chain_token` (`Topology::set_network_chain_token`; the cservice_api suite does with
  `IRCU3_CSAPI_PINS=chain`, the default, and `IRCU3_CSAPI_PINS=static` keeps static pins), cservice-api follows the
  signed network config instead: `irc.network_admin_key` is the cluster's admin key and `irc.network_chain.urls`
  every member's `http://<container IP>:8080/network-chain` with the chain token (`csapi::CHAIN_TOKEN`), refreshed
  every 10 s. The members then start before cservice-api (their IPs go into its config), and cservice-api accepts no
  member until a config has been signed: the suite signs version 1 of every member first and waits for cservice-api's
  `irc: member pins from the signed network config` log line.
- **Start**: Postgres, until it accepts TCP connections (its init is done); then Redis and cservice-api, which runs its
  migrations on the empty database at start (`database.auto_migration`, the default: no `-force-migration` is needed
  on a database cservice-api created; that flag is for a database GNUWorld created) before its IRC listener comes
  up; then the harness seeds the accounts with `psql` in the database container, before any member starts.
- **Accounts** (GNUWorld rows: MD5-salted passwords, `users.flags`, `users_fingerprints`, `levels` on `*`):
  policyd's `alice`, `bob`, `carol`, `dave` (TOTP, `JBSWY3DPEHPK3PXP`: `dave-secret <code>`) and `eve` (suspended),
  with the same passwords and ids 101 to 105 (cservice-api's own `Admin` is id 1); and two only cservice-api has:
  `opal` / `opal-secret` (id 106), CService admin level 1000 on `*` (with IP restrictions `0.0.0.0/0` and `::/0`,
  as GNUWorld refuses an admin without any), so a PLAIN login is granted operator class `oper`; and `frank` /
  `frank-secret` (id 107), CERTONLY with a registered client certificate (`csapi::cert_account_cert`, generated once
  per test process), for EXTERNAL (the response is the username, `frank`, as GNUWorld requires one).
- **Suite** `crates/scenarios/tests/cservice_api.rs` (`just csapi-test`; every test prints a `SKIP` line unless
  `IRCU3_DOCKER=1`, `IRCU3_POLICY=cservice-api` and the image is there):
  - `csapi_sasl_plain_totp_suspension_and_cert_only`: PLAIN logins of `alice`, `bob` and `dave` with his current
    code succeed; a wrong password, an unknown account, `dave` without a code or with a wrong one, the suspended
    `eve` and the CERTONLY `frank` without his certificate get `904` and still register; cservice-api's log shows
    each verdict with its reason and the calling member's name (the mesh certificate pin).
  - `csapi_sasl_external_by_certificate`: EXTERNAL with `frank`'s certificate logs in as `frank`; the certificate
    naming `alice`, another certificate, and an empty response are refused; PLAIN over TLS with the certificate
    satisfies CERTONLY.
  - `csapi_plain_with_a_registered_certificate_needs_the_password`: PLAIN with `frank`'s registered certificate and
    a wrong password is refused (cservice-api's PLAIN always checks the password; GNUWorld would let the
    certificate stand in), with the right one it logs in.
  - `csapi_chain_pins_follow_the_signed_config` (chain pins only): a login on the last leaf works while it is in the
    signed config; the leaf is stopped, config 2 without it is signed, cservice-api logs the new head, and once the
    leaf runs again (isolated) its clients' logins get `904` (cservice-api refuses its certificate at the TLS
    handshake, `client certificate is not pinned`), while the hub's still work.
  - `csapi_oper_grant`: `opal`'s PLAIN login gets `381` (the grant from `irc.oper_grants`); `alice` does not.
  - `csapi_sasl_fails_closed`: with cservice-api stopped a login gets `904` (the client registers without an
    account), and works again once it is restarted; with its Redis stopped cservice-api refuses every login itself
    (`throttle unavailable`) until Redis is back.
  - ircd refuses SASL at once from an address with 5 recent refusals (`authfail`); every test client comes from the
    Docker host, so the suite spreads its refusals over two members.
- Any other scenario runs against cservice-api the same way, e.g. `IRCU3_DOCKER=1 IRCU3_POLICY=cservice-api cargo
  nextest run -p ircu3-scenarios --test irc irc_sasl_and_tls`. `DockerCluster::policyd_control_url` is `None` in
  this mode (cservice-api has no test control). On a failure, `tests-output/<run_id>/` also holds
  `cservice-api.log` and `csapi-db.log`.

## Writing a scenario

Add an async fn over `&mut Ctx` to a file in `crates/scenarios/tests/` and wrap it in `scenario!`:

```rust
scenario!(
    async fn my_scenario(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;                         // start the topology and wait for convergence
        let [a, b] = split_groups(&topology());     // two sides of a split
        ctx.net.partition(vec![a, b]).await?;       // `ctx.net` is the `Network`
        let session = ctx.session_id();
        ctx.inject("hub1", op).await?;              // an `InjectOp`
        ctx.net.heal().await?;
        let (report, _oracle) = ctx.converge_and_check().await?;
        Ok(())
    }
);
```

Use `scenario!(seeds = N, async fn ...)` to set the scenario's default sim seed count.
See `partitions.rs` for faults, `channels.rs` for `inject` and `irc.rs` for clients. Everything goes through the `Network`
trait so the same code runs on both backends; use `Network::sleep` instead of real sleeps.

## Network config of the test network

Dial addresses are per node (README, "Mesh links and dial addresses"). The harness renders them the private way by
default: `network.toml` members and signed configs carry no `address`, and each member's `node.toml` lists the
members it dials as `[[peer]]` blocks with `address = "<name>:7000"`. The dialling side is ircd's earlier rule,
kept for the test networks: the lower id of each `[[link]]` dials (`Topology::peers`), so a hub lists the hubs and
leaves with higher ids, a leaf (and the tap) lists nobody and learns no hub address, and a spare's hubs list it
before the config that adds it exists (it is dialled once that config applies). `Topology::set_signed_addresses(true)`
renders the other mode: every address in `network.toml` (and in signed configs built from `Topology::member_network`)
and `[[peer]]` blocks with the name only. The sim backend connects the same pairs (`Topology::dial_pairs`). Servers
outside Docker that the admin UI polls (`IRCU3_EXTRA_NODES`) bring their own `node.toml`; nothing is rendered for
them.

The harness renders each member's `network.toml` with an empty `[jupe]` table (`nick = []`): the test network starts
without nick jupes, and the node ignores the table anyway (it only takes effect through a signed config). To try nick
jupes on a running Docker network, add nicks to a copy of the rendered file and sign it with the run's admin key
(`IRCU3_ADMIN_KEY`):

```toml
[jupe]
nick = "X,Bot[1]"
```

```sh
ircd network sign --key admin.key --out next.json network.toml
curl -H 'content-type: application/json' --data-binary @next.json http://127.0.0.1:<admin port>/network-config
```

In the simulator, set `NetConfig::nick_jupes` on the config a test proposes (`crates/sim/tests/features.rs`
`a_signed_nick_jupe_is_refused_on_every_node`); on a single `Server`, the `oper` harness's `H::set_nick_jupes`.

## Oracle

`converge_and_check` ends every scenario with `harness::Oracle::check` over the live nodes and every event any node
created (`Network::audit_all`, killed incarnations included). It asserts that all ready nodes have the same
`state_hash`, that every confirmed injection is held and not cut off by an exclusion, and, unless an `Exclude` was
created, that each node's state equals the oracle's expected state for its seq vector on its own server.

Without a split the expected state is one fold of the events in the log's total order. A split is a
`Partition` per side and its heal a `Merge` whose state is `merge::merge_sides_at` of the sides' *states*
(`docs/design/split-semantics.md`); the audit carries the events, not those states. The oracle therefore models the
branches from the audit alone:

- **Per node:** among the Merges that include the node's server, the last one its branch went through (one no other
  Merge descends from, i.e. no `SideRef` cut covers it; of several, the lowest `(stamp, origin)`, which wins as a
  concurrent Merge). The expected state is that Merge's state rebuilt from its side states, then the post-cut events
  in a `core::Log` following the node's server (`Log::with_own_server`): later Partitions fork it, later Merges
  (checkpoints included) are resolved the same way. With no such Merge it is a `Log` from genesis over every event.
  Events a Merge subsumes count only through its side states, whether or not a node happened to hold them.
- **Per side state:** for a `SideRef { side, cut, hash }`, the events up to `cut` on a server of `side`, by the same
  rule (recursively: a side state may itself contain Merges). The result must hash to the `SideRef`'s hash. A
  producer's cut is its applied contiguous seq vector, which leaves out a branch fence applied out of its origin's
  order (a Merge is inserted as soon as it arrives; a Partition whose origin's earlier events the producer lacks is
  placed at its own key), so if the events up to `cut` do not match, they are tried with each `Partition` or `Merge`
  beyond `cut` that involves the side and is stamped at most `max_stamp`, then with all of them. Each set is folded
  from its last Merge and, failing that, from genesis over every event in it (a producer's log holds what it happened
  to receive, and a Merge it held can be inert there: a lower rival it also held, or a Merge not naming its branch).
  A side state nothing reproduces is a failure: the Merge's producer offered a state that is not the fold of audited
  events.

This handles 2-way and n-way Merges, checkpoints (single-side Merges change nothing), nested partitions, Merges inside
side states, rival Merges, and restarts during a split (a new incarnation is another origin with its own cut). Unit
tests with synthetic histories: `crates/harness/src/oracle/branch_tests.rs`; a sim heal: `oracle_follows_a_v4_split_and_heal`.

What it validates: convergence, that nothing was lost or misordered (delivery, the inputs to placement, side-state
production and transfer), and that each Merge was applied to the right side states. It shares the pure core functions
(`Log` placement, `apply`, `merge_sides_at`) with the nodes, so it does not check the merge *rules* themselves: those
are covered by the core tables and proptests (`crates/core/tests/merge.rs`, `crates/core/src/log/tests/branch.rs`) and
by the sim split suite's independent IRCu oracle (`crates/sim/tests/splits.rs`).

The partitioning scenarios run at the default rules version.

## P10 border suite

`crates/sim/tests/p10.rs` (docs/design/p10-border.md) runs the border against `SimP10Peer`
(`crates/sim/src/p10peer.rs`), a scripted ircu2 tree on the border's P10 link: a hub, a leaf and a services server with
a GNUWorld-like bot `X`. The peer applies everything with `ircu3_p10::mirror::Mirror` (ircu2's receive semantics) and
answers as ircu2 does (handshake, burst, `EA`, `Z`, collision `KILL`s, Net Rider kicks, MODE/KICK/CREATE bounces). The
world plays the host (`crates/sim/src/world/p10.rs`): only the node the applied config names the border dials, one link
at a time, 1 ms per line, a 1 s redial; `World::with_p10_peer` runs P10 traffic, `p10_set_enabled` cuts the link, a
`World::handover` carries it as ircd's hot reload does.

Every case ends in `settle`: within 60 virtual seconds, `ircu3_sim::mesh_failures` (the checks `run_seed` makes: every
node alive, ready, equal; state and counter invariants) and the P10 oracle `p10_failures` must both hold. The P10
oracle projects every node's state with `ircu3_p10::project` (the border's own projection: users, P10 servers, channels
with members, ops, voices, modes, key, limit, bans, topics, G-lines, jupes, by nick so the numerics need not match),
requires them all equal, and equal to what the peer's tree believes; it also requires no protocol violation seen by
the peer (unparsable lines, wrong direction).

Cases: burst both ways, TS wars at link time and steady state (older/equal/newer both directions), Net Rider both
directions, nick collisions crossing on the link (different/same user@IP, equal TS, crossing nick changes), mesh
nick collisions the tree sees as the gateway's `KILL` (two hubs accepting one nick at once, and a heal), a mesh
split and 3-way heal with P10 members, the border crashing, restarting, cut, SQUIT by the hub and hot reloaded, a hub
split cutting the border off, signed configs moving the border (nobody takes over), GNUWorld flows, directed
messages, registration checks against a ccontrol-like service ("Registration checks" below), the gateway and the
hubs (`gateway_and_hubs`: the gateway refuses a client, operators on every hub see its `HACK(4)`, collision and
violation notices, a hub operator's query of a P10 server and a P10 user's `WHOIS` with `317` of a hub's client), a
relink during a heal, and `p10_random_link_run` (both sides random, mesh splits, link cuts, hot reloads of the border; `SIM_SEEDS`
seeds, default 20, every failing seed reported). `the_scenarios_are_deterministic` runs each case and a random run
twice and compares trace hashes. `P10_TRACE=1` prints a random run's faults.

```sh
cargo nextest run -p ircu3-sim --test p10
SIM_SEEDS=200 cargo nextest run -p ircu3-sim --test p10
P10_TRACE=1 SIM_SEEDS=1 SIM_SEED_BASE=<seed> cargo test -p ircu3-sim --test p10 p10_random_link_run -- --nocapture
```

### P10 gateway in Docker

`crates/scenarios/tests/gateway.rs` runs the gateway topology (`IRCU3_TOPOLOGY=gateway`'s: quick plus `gw1` and
`gw2`, gateway members linked to every hub, each running `ircu3-gateway` on a `gateway.toml` that accepts
`services.testnet`) with a scripted P10 server, `ircu3_harness::p10_peer::P10Peer`, instead of GNUWorld. The peer
links to `gw1`'s published `p10_listen` port as GNUWorld does (`PASS`, `SERVER … J10 Az]]] +s6`), retrying while the
link gate is still closed, and checks:

- the burst both ways (`EB`, `EA`), and the flat tree: exactly one server per member that carries users, each
  directly under the gateway's server at numeric `[p10] numeric` plus its id, and the Hydra server at `+ 1023`, with a
  mesh client introduced from its member's server;
- a mesh client's `PRIVMSG X` reaching the peer;
- a stage-2 netsplit of `leaf2`: one `SQUIT` of its server and no `QUIT` per user, then its netjoin at the heal;
- a handoff: a new signed config naming `gw2` closes `gw1`'s link, `gw2` takes the peer's link and bursts the mesh
  users with the numnicks `gw1` gave them.

```sh
IRCU3_DOCKER=1 cargo nextest run -p ircu3-scenarios --test gateway
```

Without `IRCU3_DOCKER=1` it prints a SKIP line. The image must have `ircu3-gateway` (`just docker-build`).

### P10 gateway against ircu2

`crates/scenarios/tests/gateway_ircu2.rs` links a real ircu2 server to the gateway and checks that every event
initiated on either side comes out on both in its correct form, and that the visible state is the same everywhere.
The mesh is the quick topology plus one gateway member `gw1` accepting `ircu2.testnet` (`[p10] uplinks`, no U:line on
the mesh side); ircu2 runs as an extra container on the run's Docker network (`DockerCluster::add_ircu2`) with the
`ircd.conf` of `ircu3_harness::ircu2::render_conf`: a `Connect` block to `gw1`'s `p10_listen` (the link password of
the `[[p10_link]]` entry), `hub`, no autoconnect (the test's ircu2 operator sends `CONNECT`), `UWorld` for the mesh's
P10 server (so mesh account logins apply), the harness operator (`admin` / `admin-secret`), `NODNS`,
`CONFIG_OPERCMDS`, and head-in-sand off for what the test networks show (`HIS_WHOIS_SERVERNAME`, `HIS_WHO_SERVERNAME`,
`HIS_WHO_HOPCOUNT`, `HIS_MAP`, `HIS_LINKS`, `HIS_WHOIS_IDLETIME`, `HIS_REMOTE`; the other `HIS_*` features keep IRCu's
defaults, as on the mesh). The mesh's soft splits end 4 s after their partition (`[test] netsplit_delay_ms`).

Clients: an actor on `hub1`, one on `leaf1` (TLS, logged in as `alice`) and one on ircu2; observers on `hub2`, `leaf2`
and ircu2; an operator on `hub3` and one on ircu2. Each event is initiated from every actor, and each receiving client's
line (source, parameters, trailing) is compared with the line the initiator's own server echoes (or the line the
protocol defines, for messages):

- introduction: WHOIS (`311`, `312`, `313`, `330`, `338` and `671` where they apply, `317` with the signon time from
  `WHOIS nick nick`) and WHO of every user from every side;
- channels: creation (the creator opped), JOIN, PART with reason, KICK with reason of a user of either side (and no
  zombie left: NAMES and WHO on both sides), every channel mode (`o v b k l i m n t s p r D` and combined changes),
  TOPIC set and unset, INVITE to a `+i` channel and the invitee's JOIN, PRIVMSG, NOTICE and CTCP ACTION to the channel,
  `+m` and `+n` enforcement (`404` to the sender, nothing to anyone else);
- users: PRIVMSG, NOTICE and ACTION across, AWAY (`301` in WHOIS and to a sender), SILENCE, NICK, `+x` on a logged-in
  user (the hidden host everywhere, the real one to operators), `+i`/`+w`;
- operators: QUIT with reason and KILL of users of both sides by operators of both sides, WALLOPS, the `$*.testnet`
  notice, GLINE add and remove (STATS g on the other side);
- servers: ircu2's LINKS and MAP (the flat tree under the mesh's P10 server, nobody left bursting, the user count per
  server), the `Completed net.burst` and `acknowledged end of net.burst` notices, a stage-2 netsplit of `leaf2` and its
  netjoin, and an ircu2 `SQUIT` and relink of the gateway link;
- state, after the channel phase, the netsplit and the relink: NAMES, MODE with `329` (operators against operators:
  IRCu shows the key to channel operators only), TOPIC with `333`, the ban list with setter and time, from a client on
  every server, and the WHOIS of every user.

It does not stop at the first mismatch: it prints one table of every failed check (event, initiated on, observed on,
expected, got) and writes every check to `tests-output/gateway-ircu2/features-<off|on>.txt` with ircu2's log. A
failing check fails the test unless it is listed in the test's `KNOWN` table. Two tests: `[p10] network_features` and
ircu2's `FEATURE NETWORK_FEATURES` both off (the production pairing), and both on.

```sh
DOCKER_CONTEXT=colima-rekey IRCU3_IMAGE=<ircu3 image> just gateway-ircu2
```

`just gateway-ircu2` builds ircu2 from `IRCU2_DIR` (default `../ircu2`, target `runtime-tree`) as `IRCU3_IRCU2_IMAGE`
(default `ircu2:conf`) and runs both tests; the ircu3 image comes from `just docker-build`.

#### Soak

After the scripted phases each test runs a soak phase (`crates/scenarios/tests/gateway_ircu2/soak.rs`): a seeded
random driver with clients on every mesh server that takes clients and on ircu2, all drawing nicks from one pool of
twelve, on four channels. It draws connects, quits, nick changes (to free nicks, and races of a client on each side
taking one nick, or registering with it, at the same moment, which collide and are settled with kills as ircu2's
`ms_nick` does), joins (with keys, after invites), parts, kicks, channel modes from channel operators (`o v b k l i m n
t s p r D`, up to three per line, and now and then from a non-operator, which its server refuses), topics, invites,
`AWAY`, `+i`, operators' `OPMODE`, `CLEARMODE` and `KILL` from both sides, and ircu2's operator dropping the gateway
link (`SQUIT`) and linking it again, with both sides acting while it is down (nicks taken on both sides then collide in
the net bursts). Odd seeds set `+D` and keep the link up, even seeds drop the link and never set `+D`: a net burst
does not say which members of a `+D` channel are hidden (known-issues.md, "What a P10 net burst does not carry").

Observers, one on every mesh server and one on ircu2, sit in two of the channels and never act. Every 100 operations
and at the end the driver lets the network settle and compares, between clients that must see the same thing:

- per channel, among its operators, among its other members and among outsiders (each viewer's standing from its own
  server's `NAMES`), on both sides: `NAMES` with prefixes, `MODE` with its parameters and `329`, `TOPIC` with `333`,
  the ban list with setter and time, and `WHO` of the channel (sorted);
- from every observer against the one on ircu2: `WHOIS` of every nick of the pool (a user one side has and the other
  lacks shows as `401` against `311`), of the observers and of the operators, all but the idle time; `LIST` (sorted);
  and `LUSERS`'s global counts (`251` without its server count, which differs by design: each side counts the
  other's servers as the border presents them; `252`, `254`).

Replies that differ between ircu2 and the mesh without saying anything different about the state are compared as
equal: for a secret or private channel the viewer is not on, ircu2 answers `NAMES` with nothing at all where the
mesh sends `366`, and for a secret one `TOPIC` with `442` where the mesh sends `403`. A member that joined a `+D`
channel and has not been revealed sees itself in `NAMES` and `WHO` and nobody else does, so each viewer's own
hidden entry is left out. The driver clears no topic while the link is down (known-issues.md, "What a P10 net burst
does not carry"). Beyond that the comparison tolerates these documented differences, and no others:

- A ban either side holds from a net burst (setter `*`) is compared without setter and time, and those bans without
  their order, after the others (known-issues.md, "What a P10 net burst does not carry").
- Adjacent bans that share setter and set time, the bans of one `MODE` line, are compared without their order: ircu2
  lists them last mask first, the mesh in mask order (ircu-differences.md, "Ban list order within one change"). Other
  bans set by `MODE` are compared in order, newest first.
- A ban's set time may differ by one second for the same mask and setter: a P10 `MODE` carries no time and each end
  stamps the ban when it processes the change, as two ircu2 servers do.
- After a relink, ircu2 may hold a channel's limit or key that the mesh lacks (known-issues.md, "A limit and key the
  older burst wipes"). Every relink marks every channel's limit and key; a change that leaves both ends agreeing
  unmarks one (from the mesh a `+l` or `+k`, which ircu2 takes as forced; on ircu2 a `-l`, or an `OPMODE` or
  `CLEARMODE` `-k`). Only a marked limit or key is left out of ircu2's `MODE` reply when the mesh's has none; a
  limit or key on both sides with different values, or one on ircu2 only with no relink since its last such change,
  still fails. The marks and unmarks are in the seed's log.

A difference still there after five comparisons over about 25 s is a failed check named `soak seed=<seed> …` in the
table, its `got` column the line diff (`-` only in the reference view, `+` only in this one). Every seed's operations
and comparisons go to `tests-output/gateway-ircu2/soak-features-<off|on>-<seed>.log`.

Changes of one channel that cross on the P10 link end differently on two linked ircu2 servers too (known-issues.md,
"Changes that cross on the P10 link"). As the P10 border fuzz does, the driver spaces a channel change from the other
side's last change of that channel by 3 s, counts a quit or a kill as a change of every channel the user was in, and a
link drop or relink as a change of every channel by both sides once the relink's net bursts ended (ircu2's `MAP`
shows no server bursting). Each channel has a side that mostly acts on it and changes now and then, so the spacing
holds few operations back. Nick changes, connects and everything else run concurrently.

The seed fixes the draws; which client a draw picks follows the network's state, so a seed replays what it did, not
its timing.

```sh
# Only the link and the soak, three seeds of 2000 operations each:
DOCKER_CONTEXT=colima-rekey IRCU3_IMAGE=<ircu3 image> IRCU3_SOAK_ONLY=1 IRCU3_SOAK_SEED=1,2,3 IRCU3_SOAK_OPS=2000 \
    just gateway-ircu2
```

`p10_random_link_run_hard` adds node crashes and restarts and lets both sides draw nicks from one pool; `p10_random_link_run_regressions` runs the seeds of
each of those fixes.

## Registration checks

The registration checks (operating.md "Registration checks") are tested at every layer:

- **Config**: `crates/core/src/regcheck.rs` (templates, built-in queries, `check_all`), `crates/core/src/netconfig.rs`
  `registration_checks_use_the_extended_extension` (the encoding: unchanged without checks, the extended extension
  with them, through postcard, JSON, named MessagePack and an event), `crates/host/src/config.rs`
  `registration_disable_checks` and `network_registration_checks`.
- **Pipeline**: `crates/irc/src/regcheck/tests.rs` (reply grammar, `OK`/`NO`/`MORE`/`AGAIN`, timeouts of soft and
  hard holds, `verify`'s escalation, unreachable accept/reject, disabled checks).
- **Border**: `crates/irc/src/server/border/tests/xquery.rs` (`XQ` out and `XR` in, an `XR` from a server not asked
  or for another server ignored, parallel checks, `wait_for_sasl`, `DISCONNECT`, a disabled check in `STATS b` and
  the unknown-name warning, the relay for another member's client over query frames, pending checks across a hot
  reload); `crates/irc/src/commands/stats/tests.rs` `checks_are_operator_only`.
- **Simulator**: `crates/sim/tests/p10.rs` `p10_checks_refuse_and_accept` and `p10_checks_peer_gone`: `SimP10Peer`'s
  `CheckService` answers `CHECK` as ccontrol (`OK`, or `NO Connection limit exceeded from <ip><url>` for an address
  over its limit); clients of the hubs are checked through the gateway, refused with that reason or registered; with
  the service squit or the P10 link down the check is unreachable and the client accepted.

### Registration checks against real ccontrol (opt-in)

`crates/scenarios/tests/ccontrol.rs` is the acceptance test with Undernet's own services: a cluster of 2 hubs and a
leaf whose hub1 accepts GNUWorld (`Topology::set_p10_link`: `p10_listen`, a plaintext `[[p10_link]]` and
its password file), a signed config naming hub1 the border with the `limits` check (`dronecheck` against
`services.testnet`), and next to it on the run's network GNUWorld's Postgres (`postgres:17-trixie`, initialised by
`contrib/gnuworld-link/dbinit` from the gnuworld source) and GNUWorld (`ircu3-gw/gnuworld:latest` with
`contrib/gnuworld-link`'s config templates) dialling hub1. ccontrol's database gets an ISP `ircu3-harness` (clones per
/32, limit 2, no G-lines) for the private ranges the Docker host's clients come from. Two clients register (on hub2
and on the leaf); the third is refused on the border and on hub2 with ccontrol's reason (`ERROR :Closing Link: …
(Connection limit exceeded from <ip>. Visit https://www.undernet.org/gline#ex-conn for more information.)`); after one
leaves, a client registers again. The GNUWorld containers are `ircu3-rc-<run id>-{gwdb,gnuworld}`, removed before the
cluster.

It skips unless `IRCU3_DOCKER=1` and `IRCU3_CCONTROL=1`, the images are there and the gnuworld source is found. The
ircd image must have the registration checks:

```sh
docker build -f docker/Dockerfile --build-arg CARGO_FEATURES=test-control \
  --build-arg IRCU3_VERSION="$(docker/version-id.sh)" -t ircu3-rc:test .
IRCU3_DOCKER=1 IRCU3_CCONTROL=1 IRCU3_IMAGE=ircu3-rc:test DOCKER_CONTEXT=colima-rekey \
  cargo test -p ircu3-scenarios --test ccontrol -- --nocapture
```

## S-lines

S-lines (operating.md "S-lines") are tested at every layer:

- **Core**: `crates/core/src/sline.rs` (types `A`/`P`/`C`/`L`/`Q` and their letters, the `[sline]` check, expiry,
  `ms_sline`'s update rules by the act's stamp, no record ceiling), `crates/core/src/netconfig.rs`
  `sline_uses_the_extended_extension_version_2` (the encoding: unchanged without the table, version 2 with it),
  `crates/core/tests/services.rs` (the spam filter's `ServiceAct::Sline`, its refusals, at most one `sline` holder),
  `crates/core/tests/p10.rs` `a_p10_sline_changes_nothing` and `merge_keeps_the_latest_slines`; the netchain vectors
  `sline*` and `services-sline*` (`crates/host/src/netverify/vectors.rs`) and `crates/host/src/config.rs`
  `network_sline`.
- **P10**: `crates/p10/src/parse/tests.rs` `slines`, `render/tests.rs`, `translate/tests.rs` (`SL` ignored).
- **Matcher**: `crates/irc/src/sline/tests.rs`: conformance with ircu2's `regcomp`/`regexec`/`sline_check_pattern`
  on realistic patterns (URLs, two groups, no group, POSIX classes, anchors, intervals, case, groups that did not take
  part, 15 groups, bytes, the empty TAGMSG text), the documented leftmost-first difference, POSIX bracket rewriting,
  invalid patterns, the matcher's order and types, verdict parsing, an unbounded hold queue, notice texts.
- **Border**: `crates/irc/src/server/border/tests/sline.rs`: an `SL` from the P10 side ignored and counted.
- **Simulator**: `crates/sim/tests/services.rs` `the_spam_filter_is_a_service_member`: the service member holding
  `sline` sets an S-line every hub applies and answers held messages (`FakeService::spam_refuse`): allowed, blocked
  (`401`/`404`), timed out (blocked) while it is silent, delivered at once once it is gone; a service without `sline`
  refused. `crates/sim/tests/p10.rs` `p10_sline_is_ignored`: `SL` lines from the P10 tree change no node's S-lines.

## Service members

Service members (docs/design/service-members.md, operating.md "Service members") and the SASL service backend are
tested at every layer:

- **Core** (`crates/core/tests/services.rs`): the grant checks of `NetConfig::check` and the grants' encoding
  (postcard, JSON, named MessagePack; an unknown scope refused); pseudo-users within `nicks`, `umodes` and
  `max_pseudo_users`; `account.set` on another server's user, forced topic, mode and kick; refusals (another
  service's scope, another service's pseudo-user, `user.kill` of a protected target, a G-line over the cap); the same
  log applied to two states refusing the same events, and the log counting them (`service_refused`); a config change
  mid-log taking `gline` away at its position; pseudo-users quitting at the service's `ServerRestarted` and on the
  other side of a `Partition`; every server-sourced act (`ServiceAct`: kill, G-line of every mask form, jupe, kick,
  topic, invite, S-line) applied and refused; the connect time kept across a nick change. `netconfig.rs` `role_variant_indices_are_append_only`.
- **Simulator** (`crates/sim/tests/services.rs`, with `FakeService`, `crates/sim/src/service.rs`, attached by
  `World::attach_fake_service`): a service member `x` (and a second, `y`) on a 3-hub mesh: no client
  listener, pseudo-user X introduced and echoing (also `X@x.simnet`), an account set on a user of another hub, a drone
  G-lined, a jupe and an over-cap G-line refused at once, X gone on the side of a split without x and back at the
  heal, gone after a crash and re-introduced after the restart; a registration check naming `x.simnet` answered `NO`
  (refused with the reason), `OK` (registered) and unreachable once x is down (accepted); SASL with
  `WorldOptions::sasl_service`: PLAIN and EXTERNAL logins, an empty authzid and a wrong password refused, a verdict
  from `y` for x's exchange ignored (the client fails at the timeout), x down (fail closed); rules activation not held
  back by a service advertising only the released version; server-sourced `OPMODE`/`CLEARMODE` shown from a server name, a `MODE`
  without `channel.mode` and the act from an ordinary member refused, a server `NOTICE` and `WALLOPS` from
  `x.simnet`, a server notice refused without `server.notice`; `name@x.simnet` reaching the service without a
  pseudo-user (`401` for an unknown name, `402` with the service gone, no answer to a NOTICE); the server's `KICK`,
  `TOPIC`, `INVITE` (past `+i`), channel `NOTICE`, `KILL` (a `+k` target refused), G-line and its deactivation, and
  jupe as clients and every hub see them (`a_service_server_kicks_kills_and_glines`).
- **Embedding** (`crates/service/tests/echo.rs`): the README's echo service on `ircu3-service`'s tokio runner against
  an in-process mesh of two hubs (`ServerHost`) over in-memory links: the signed config with the grant applies, the
  service introduces `Echo`, a user of the other hub gets its echo, an out-of-scope nick and G-line are refused with
  the node's reason; final events arrive and Echo reaches the final state; the member is frozen, encoded, restored in
  a new runner and still echoes, with Echo never having quit. `crates/service/src/config.rs` tests `service.toml`.
- **ircd** (`crates/host/src/config.rs`): `sasl_backend_policy_or_service` (the default, the service backend, every
  config error, a service member refused as an ircd), `network_services` (`[[service]]` for `ircd network sign`);
  the netchain vectors `services*.json` (`crates/host/src/netverify/vectors.rs`, for cservice-api's Go port).

```sh
cargo test -p ircu3-core --test services
cargo test --release -p ircu3-sim --test services
cargo test -p ircu3-service
```

## Restarts and visibility (`ircu3-sim` `restarts.rs`)

Three hubs and three leaves (l1 on h1 and h2, l2 on h2 and h3, l3 on h1 and h3). Every case ends with every server
visible on every node with an empty `unseen_by` and a client registering on every server it checks; the two-leaf
cases also require that no host got a visibility warning (`server/visibility.rs`). The random cases do not: with a
server killed every few seconds, a restarted server's merge can be put off past the warning's 30 s grace, which is
what the warning reports.

- `two_leaves_on_a_shared_hub_restart_together_and_become_visible`, `..._staggered_...`: l1 and l3 killed together,
  down for 0.2-30 s (shorter and longer than the reachability timeout plus the partition settle time), restarted
  together, in either order or a few seconds apart.
- `two_leaves_with_a_hydra_session_restart_together_and_become_visible`: the same with a Hydra session whose primary
  is on l1 and standbys on l3 and h3.
- `messages_flow_both_ways_after_a_split_with_the_hydra_primary_on_the_far_side`: primary on h3, standbys on h1 and l2,
  an observer on h1; split `[h1 l3] | [h2 h3 l1 l2]` for 10 or 40 s; once the observer sees the user's netjoin, every
  channel line either sends reaches the other.
- `a_server_stranded_on_a_branch_rejoins_and_becomes_visible` (split-semantics.md, "A stranded server").
- `a_server_stranded_behind_peers_outside_their_side_rejoins`: the same with every peer of the stranded leaf (both its
  hubs) restarted onto a branch whose side they are not in yet; it rejoins through them, since a server of that side
  is in reach.
- `random_restart_sequences_end_with_every_server_visible`,
  `random_restarts_and_partitions_with_a_hydra_session_end_with_every_server_visible`: 2-6 rounds of one to three
  servers of any role killed and restarted, and (second case) random two-way partitions and a Hydra session.

Three at once can leave a restarted leaf with no live uplink: it is Ready only by `JoinGrace`, on a log holding what a
restarted neighbour relayed. Such a node emits no restart events until its first ready peer settles that its genesis is
the network's: an `Exclude` from that log can close the neighbour's old incarnation below events the network already
folded, and once a growth checkpoint takes the leaf into the branch it contradicts every base, the leader's checkpoint
included, so no snapshot can be re-entered (`reentry_conflicts` climbing, nodes `Adopting` for good).

### An external service against `just irc-up`

A service written on `ircu3-service` (`crates/service/README.md`) can join the Docker test network as its service
member and be tried with real IRC clients:

```sh
IRCU3_SERVICE=x.testnet just irc-up                                  # quick topology; `full` works too
IRCU3_SERVICE=x.testnet IRCU3_SERVICE_SCOPES=pseudo,sasl.answer IRCU3_SERVICE_NICKS='X,W*' just irc-up
cargo run -p ircu3-service --example echo -- tests-output/irc-up/service.toml   # or your service, same file
```

`irc-up` adds the member to every `network.toml` (role `service`, id 1001, no votes, no addresses, a `[[link]]` to
every hub), generates its certificate (SAN: its name) like every member's, starts no container for it, and once the
network is up proposes signed config version 1: the initial members and the service member, with its `[[service]]`
grant (`member`, the scopes, the nicks; the other grant fields at their defaults). It waits until every node applied
it. Rules activation never waits for a service, so the network is ready without it.

**How the service reaches the hubs.** The hubs' mesh port (7000) is published on the host: hub *i* (topology order)
at `IRCU3_PORT_BASE + 60 + i`, or at `30700 + i` without a port base, on 127.0.0.1 (with `IRCU3_HOST_IP` set: on
all interfaces, and the addresses name that IP). The ports are fixed, so they hold when a hub's container restarts. The
service dials these addresses (its `service.toml` `[[peer]]` entries); nobody dials a service. TLS still checks the
member names, not the dial address: the service verifies each hub's certificate against its pin and its SAN (the hub's
name, e.g. `hub1`), and the hub verifies the service's certificate the same way, so `127.0.0.1:<port>` works without
certificate changes. The configs carry no member addresses (the harness's private-address mode), so no address
inside the Docker network is ever offered to the service.

**Files.** `irc-up` writes to `tests-output/irc-up/` (`IRCU3_ARTIFACTS_DIR/irc-up`), overwriting the last run's,
and prints the paths:

| File | What |
| --- | --- |
| `service.json` | Everything below as JSON (absolute paths), written last and removed at teardown: `run_id`, `name`, `id`, `scopes`, `nicks`, `cert`, `key`, `pins` (each member's certificate SHA-256), `network_toml`, `signed_config`, `config_version`, `admin_key`, `admin_public_key`, `hubs` (hub name to mesh address on the host), `service_toml`, `nodes` (each node's `tls` and `plain` client address and its `admin` API URL), `dashboard`, `faults` |
| `<name>.crt`, `<name>.key` | The member's certificate and key (PEM, key mode 0600). Certificates are self-signed; the network pins them by SHA-256 (`cert_sha256` in `network.toml`), there is no CA |
| `network.toml` | The network config every member started with: what the service starts with (`network_config` of `service.toml`). It also holds the `[[service]]` grant, so `ircd network sign` turns it into a signed config |
| `network-config.json` | The signed config version 1 with the grant, as proposed (`{"config": …, "signature": …}`, the body of `POST /network-config`) |
| `admin.key` | The run's network admin secret key (64 hex digits, mode 0600): the harness's test key, to sign further configs (version 2 and up) |
| `service.toml` | A `ServiceConfig` for `ircu3-service` filled in for this network: name, id, `network.toml`, certificate, key, the admin public key, a `[[peer]]` per hub (and `max_rules_version` with `IRCU3_MAX_RULES`) |

A test that changes the grant signs the next config with the admin key and posts it to a node's admin API
(`nodes.<node>.admin` in `service.json`; the harness admin token is `IRCU3_HARNESS_ADMIN_TOKEN`, else the one kept in
`~/.config/ircu3/harness-admin-token`):

```sh
cd tests-output/irc-up
ircd network sign --key admin.key --out next.json network.toml   # after editing [[service]]
curl -H "Authorization: Bearer $(cat ~/.config/ircu3/harness-admin-token)" -H 'content-type: application/json' \
     --data-binary @next.json "$(jq -r .nodes.hub1.admin service.json)/network-config"
```

To keep the same certificates across runs (e.g. a service with its own copy of them), set `IRCU3_CERT_DIR`; to keep
the admin key, `IRCU3_ADMIN_KEY`.

**Running the service in a container instead.** Not needed: the published mesh ports cover it. A container on the
run's network (`ircu3-<run_id>`) could dial `hub<i>:7000` directly, with `[[peer]]` addresses changed accordingly.

### Faults in the `just irc-up` network

`irc-up` serves a fault control next to its admin UI (`IRCU3_UI_BIND`:`IRCU3_UI_PORT`, default
`127.0.0.1:8090`), applying the harness's iptables and netem faults to the running containers:

```sh
just irc-fault partition hub1,x.testnet hub2,hub3,leaf1,leaf2   # groups: comma-separated names
just irc-fault heal                                           # removes every partition rule
just irc-fault delay hub2 300                                 # egress delay in ms; 0 removes it

curl -X POST http://127.0.0.1:8090/_fault/partition -H 'content-type: application/json' \
     -d '{"groups": [["hub1", "x.testnet"], ["hub2", "hub3", "leaf1", "leaf2"]]}'
curl -X POST http://127.0.0.1:8090/_fault/heal
curl -X POST http://127.0.0.1:8090/_fault/delay -H 'content-type: application/json' -d '{"node": "hub2", "ms": 300}'
```

- `partition`: every node drops all traffic from and to the nodes of the other groups. A node in no group keeps all
  its links. Name the service member in a group to put it on that side: the nodes of the other groups then drop the
  mesh traffic that reaches them through their published mesh port (from the Docker network's gateway or from
  outside its subnet), while their client and admin ports stay reachable. A service named in no group stays linked to
  every hub and relays between the sides, so the split does not happen; name it.
- `heal`: flushes the partition rules on every running node (the service's links come back too).
- `delay`: `tc netem` on the node's egress; a delay of 0 removes it. Only containers (not the service).

Each answers `200` with the fault as the fault schedule records it (`partition [hub1 x.testnet] | [hub2 hub3 leaf1
leaf2]`), `400` for unknown names, a single group or a malformed body, `500` when applying it failed. `irc-up`
prints each applied fault. The endpoint has no authentication: keep `IRCU3_UI_BIND` on loopback or a trusted
network.

### A P10 gateway on the test network

`IRCU3_GATEWAY=<n>` adds `n` gateway members to `just irc-up`'s network (`Topology::set_gateways`), as a P10 gateway
runs in production (docs/gateway.md):

```sh
IRCU3_GATEWAY=2 just irc-up                         # gw1 carries the link, gw2 is a standby
IRCU3_GATEWAY=1 IRCU3_SASL=p10 just irc-up          # SASL relayed to the P10 services (X)
```

- **Members.** `gw1` to `gw<n>`, role `gateway`, ids 1011 and up, zero votes, no `address` and no `client_address`,
  each linked to every hub and dialling them. Their containers run `ircu3-gateway` from the same image: the
  entrypoint picks it because the harness uploads a `gateway.toml` instead of a `node.toml` (no client listeners,
  operators or SASL backend; `p10_listen = "0.0.0.0:4400"` and a plaintext `[[p10_link]]` accepting
  `services.testnet` from the private address ranges, its password in `/etc/ircu3/p10.pass`, drawn per run).
- **`[p10]`.** `network.toml` gets the table (`mesh.testnet`, numeric 1, `gw1` the gateway, `services.testnet` the
  only uplink and a uworld server, `network_features` off as for a GNUWorld built as shipped;
  `IRCU3_P10_NETWORK_FEATURES=1` turns it on, for one built with `NEW_IRCU_FEATURES`); once the network is up `irc-up` signs and proposes config 1 with it and waits
  until every node applied it.
- **Files.** `tests-output/irc-up/gateway/`: `gnuworld.env` (the run's Docker network, `gw1`, port 4400, the
  password and the server name, mode 0600) for `contrib/gnuworld-link/scripts/harness-link.sh`, and, to sign the
  next config by hand, `admin.key` (0600), `network.toml` (every member's pin and the `[p10]` table) and
  `network-config.json` (config 1). They are removed when `irc-up` stops.
- **Linking GNUWorld.** `contrib/gnuworld-link` (README, "Linking to a `just irc-up` gateway") starts Postgres and
  GNUWorld under the compose project `gwlink-<run id>` on the run's network; GNUWorld dials `gw1:4400`. Stop it before
  `irc-up` (it is attached to the run's network).
- **Moving the link.** Edit `gateway = "gw2"` in the written `network.toml`, sign it with the image's `ircd` and the
  written admin key and post it to a hub (`POST /network-config` with `content-type: application/json` and the
  harness admin token, `~/.config/ircu3/harness-admin-token`); then point GNUWorld at `gw2` (`GW_UPLINK_HOST=gw2` in
  the env file, `harness-link.sh up` again). The same way a config can turn `[p10] network_features` off or on.
- **SASL.** With `IRCU3_SASL=p10` the ircds relay SASL to the P10 services. GNUWorld offers it only when built with
  `NEW_IRCU_FEATURES` (`GNUWORLD_NEW_IRCU_FEATURES=1`) and paired with `IRCU3_P10_NETWORK_FEATURES=1`; a stock build
  announces no `sasl.server`, so `sasl` is not offered and `/msg X@services.testnet login` is the way to log in.

## Seed counts

Simulator suites (`ircu3-sim`) and acceptance scenarios (`ircu3-scenarios`) run once per seed in
`SIM_SEED_BASE..SIM_SEED_BASE+SIM_SEEDS`. `SIM_SEED_BASE` defaults to 0.

When `SIM_SEEDS` is unset, each suite uses its own default so that `just test` stays a fast dev
loop (about 1-2 minutes for the workspace):

| Suite or scenario | Default seeds |
| --- | --- |
| `ircu3-sim` suites | 1,000 |
| `ircu3-sim` slow suites (small replay buffers) | 100 |
| `ircu3-sim` partitions-and-flaps suite | 300 |
| `ircu3-sim` channel partition suite | 200 |
| `ircu3-sim` P10 random link run (`p10_random_link_run`, `p10_random_link_run_hard`) | 20 |
| scenarios without a cap (`probes_converge`, channel scenarios, ...) | 1,000 |
| `two_way_partition_with_traffic_both_sides`, `three_way_partition`, `flapping_links`, `delay_and_reorder`, `restart_during_partition`, `rules_activate_after_upgrade` | 100 |
| `kill_leaf_under_load_then_restart`, `kill_hub_under_load_then_restart`, `kill_two_nodes_simultaneously` | 200 |

A scenario sets its default with `scenario!(seeds = N, async fn ...)`. With `IRCU3_DOCKER=1` the
default is 20 sim seeds after the Docker run, or the scenario's own default if that is lower.

An explicit `SIM_SEEDS` overrides every default:

- `just test`: defaults above.
- `just test-full` (CI `lint-test` job): the workspace suites other than the simulator and scenario crates, then every
  simulator suite and scenario in release with `SIM_SEEDS=1000`, except the lag suites (`lag`, `feature_lag`,
  `network_lag`, `services_lag`, `p10_lag`), which then run in release at their default seeds. `just lag-full [seeds]` runs those with more seeds (default 50);
  it is slow, and its known heavy-loss edge cases are listed in [known-issues.md](known-issues.md).
- `just sim-nightly` (nightly workflow): `SIM_SEEDS=10000` with a time-based `SIM_SEED_BASE`.

## Mutation check

`just mutation-check` proves the harness detects a core that applies events in arrival order
(feature `ircu3-core/mutation-arrival-order`). It first runs controls on the unmutated core (the
sim `partitions` scenarios with `SIM_SEEDS=200`, and `just docker-test-quick` on `ircu3:test`),
which must pass. Then the same runs against the mutant must fail with a test failure whose output
shows a divergence. Logs go to `tests-output/mutation-check/`.

## Edge-case campaign

`crates/scenarios/tests/campaign.rs` reproduces the *history* of a long-lived dev network, not just its topology, and
crosses it with faults. Opt-in: every case returns at once unless `IRCU3_CAMPAIGN=1`, so `just test` stays green; cases
that reproduce open bugs fail until the bugs are fixed (marked KNOWN-FAILING; there are none today).

What the existing suites never produced (the gap analysis the campaign closes):

- History: a network that is hot-reloaded node by node (`POST /upgrade`), users connected
  before the reloads, an idle member (`tap`) in the signed config that is started, killed and restarted, an external
  member added later by a signed config (dialled by the hubs), pruned logs (tiny replay buffer plus churn), long
  downtime of a restarted member, and an external member started *before* the signed config adding it (its join grace
  runs out with no member willing to link; it links within the same second as the config applies: history `early`,
  `EARLY_EXT_PRUNED` = pruned, users; split-semantics.md "A genesis that was a join"). Existing scenarios start with a
  full topology, without Hydra, faults or membership changes.
- Fault *sequences*: a second member failing while the branch is already partitioned (a hub, the tap or the external
  member dead first, the Hydra owner's leaf after it); a member leaving and rejoining before the owner dies; faults
  during a hot reload, a config change or a hot-reload rollout (kill, restart with a stale `node.toml`, crash after
  commit, cut off); flapping below and above the reachability timeout; a restart after a 1.5 s, 5 s, 60 s or 130 s
  outage.
- Checks: liveness with bounds, not only convergence (below).
- Not covered (documented, not built): one-way loss (`iptables` in the containers; the image has no `iptables`/`tc`
  at run time for the mesh port, so the Docker backend's `partition` is the only cut), REHASH-added `[[peer]]`
  (the harness renders `[[peer]]` once at start; the spare is dialled once a config adds it, which is the same code
  path but not the REHASH reload).
- Checkpoint knobs: `IRCU3_CHECKPOINT_MS` and `IRCU3_CHECKPOINT_MAX_EVENTS` (the older `IRCU3_SIM_CHECKPOINT_MS` is an
  alias of the first) make the campaign render `[test] checkpoint_interval_ms` / `checkpoint_max_events` into every
  `node.toml` (`Topology::set_checkpoints`; only `test-control` builds of ircd accept them, the sim parses the same
  keys), so growth checkpoints are frequent on both backends.

Invariants (bounds: sim 7 s for a Partition and 10 s for a promotion, Docker 10 s and 15 s; reachability 2 s + settle 2 s
+ margin; measured from the owner's fault, also in the `rejoin_*` cases):

- I1 a member unreachable beyond the bound gets a `Partition` without it, and `state.side` of every live node on the
  hubs' side loses it within 3 s (I1b: a Partition that apply ignored, the growth-checkpoint incident);
- I2 a Hydra session whose owner leaf is dead, with an acked standby on the hubs' side, is promoted within the bound;
- I3 the session is never removed or duplicated, also when the owner restarts; after recovery every node holds exactly
  one alice with a Hydra record, states are identical, `state_invariant_failures` is empty;
- I4 lines the client sends after the promotion reach the observer exactly once; the observer never sees a QUIT/JOIN
  of the session's user, except what IRCu shows: an ended session's split `QUIT` and nothing after it, and in
  `hub_split_keeps_owner_*` (the observer on a far side) the split `QUIT` and the net-join `JOIN` at the heal.

Where hydra.md "Owner-uplink domain" forbids a migration, the campaign expects the session to **end cleanly** instead
of I2/I3 (`Outcome::Ended`): no node ever shows alice owned by another server than leaf1 (no second owner), the hubs'
side drops her within the promotion bound, the standby's client gets `HYDRA DETACHED SPLIT`, after the recovery nobody
holds alice (no ghost) and the observer saw exactly her split `QUIT` (no `JOIN`/`QUIT` blip at the recovery). These cases are (topology: leaf1 links hub1 and hub2, alice's domain; leaf2, the standby's leaf, hub2 and
hub3):

- `hub_split_*` (`HubSplit` = `[hub1] | [hub2] | [hub3 + every leaf]`): leaf1 is cut off from both uplinks, no side
  holds the whole domain; the primary is killed `HYDRA DETACHED ISOLATED` at its own `Partition`.
- the owner leaf dying while one of its uplinks is dead (`domain_blocked`: `kill_hub_then_owner_*`,
  `kill_hub1_then_owner_8s_fresh`, sweep `KillThenOwner("hub2", …)`): the hubs' side cannot tell the dead uplink from
  one that is with the owner.
- the standby's leaf cut off from every uplink before the owner dies (`standby_lost`: sweep
  `RejoinThenOwner("hub2", 30000)` with hub3 dead in the background): the standby was detached `SPLIT` and the campaign's
  client does not attach again, so no standby is left.

The positive side of the same rules: `hub_split_keeps_owner_*` (`[hub1 leaf1 …] | [hub2] | [rest]`: the primary keeps
its session through hub1, is never killed, alice is back owned by leaf1 at generation 0 after the heal and speaks),
`kill_hub3_then_owner_*` (hub3 is no uplink of leaf1: promotes) and `kill_hub_remove_then_owner_*` (the dead uplink
removed by a signed config while whole, then the owner dies: promotes).

Each case prints `CAMPAIGN <backend> case=<name> history=<flags> <metric>=<value> seed=<n>` (promotion and Partition
latencies, `rejoin_ms[<member>]`); with `IRCU3_CAMPAIGN_OUT=<file>` they are appended to that file. History flags: `act` (every node hot
reloaded), `tap`, `ext` (external member), `prune`, `pre` (users before the hot reloads), `big` (5 hubs + 6 leaves + the
external member), `early` (the external member started 5 s before the config adding it; also records
`early_spare=ready:<bool>,rules:<v>` before the config and the member's `genesis_rejoins` after).

```sh
just campaign-sim                 # every case, 20 seeds each (about 4 min; stops at a case's first failing seed)
just campaign-sim 3 -E 'test(=kill_tap_then_owner_8s_dev)'
IRCU3_CAMPAIGN=1 IRCU3_CAMPAIGN_SWEEP=2000 IRCU3_CAMPAIGN_JOBS=8 cargo nextest run -p ircu3-scenarios --test campaign \
    -E 'test(=campaign_random_sweep)'   # random history x random fault, no stop at the first failure; SWEEP lines
IRCU3_CHECKPOINT_MS=3000 just campaign-sim          # frequent growth checkpoints ([test] keys of node.toml)
IRCU3_CHECKPOINT_MS=3000 IRCU3_CHECKPOINT_MAX_EVENTS=200 DOCKER_CONTEXT=colima-rekey IRCU3_IMAGE=ircu3:test \
    just campaign-docker -E 'test(/^rejoin_/)'   # the same on Docker (test-control image)
just docker-build && DOCKER_CONTEXT=colima-rekey IRCU3_IMAGE=ircu3:test just campaign-docker   # about 25 min
IRCU3_INCIDENT_DOWN_S=130 IRCU3_PORT_BASE=30100 IRCU3_DOCKER=1 IRCU3_CAMPAIGN=1 SIM_SEEDS=1 cargo nextest run \
    -p ircu3-scenarios --test campaign -E 'test(=incident_long_kill_python)' --no-capture   # Python client --raw, 130 s outage
```

Reproduce one failure with its seed: `IRCU3_CAMPAIGN=1 SIM_SEEDS=1 SIM_SEED_BASE=<seed> cargo nextest run -p
ircu3-scenarios --test campaign -E 'test(=<case>)'`; a violation prints a state dump of every live node (`reachable`,
`visible`, `state.side`, alice's owner/generation, the Partition/Exclude/ServerRestarted events).

Case names: `kill_owner_*`, `partition_owner_*`, `pause_owner_*`, `flap_owner_*` (owner leaf failures) x histories
`fresh`, `activated`, `dev`, `dev_pruned`, `dev_big`; `kill_*_then_owner_*` and `rejoin_*_then_owner_*` (a second
failure after a first, with or without a rejoin by snapshot); `kill_hub_remove_then_owner_*`;
`kill_standby/hub/idle/external_*`, `hub_split_*`, `hub_split_keeps_owner_*`; `kill_owner_early_ext_pruned`,
`kill_external_member_early_ext_pruned` (the external member started before its config, history `early`);
`config_during_split_*`, `config_remove_dead_owner_*`; `kill_owner_reload_hub_*`, `crash_owner_in_reload_*` (sim
only); `activation_*` (faults during a hot-reload rollout of every node, then a Hydra session and a leaf kill);
`python_*_dev` and `incident_long_kill_python` (Docker, Python client); `campaign_random` / `campaign_random_sweep`.
