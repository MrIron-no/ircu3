# Installing ircu3

How to build ircu3, install it on Linux servers under systemd and bring up a first network. It assumes you know ircu2
and Linux administration. [docs/operating.md](docs/operating.md) is the reference for every setting and behaviour
mentioned here.

ircu3 is pre-release software and not ready for the open internet; see
[Limitations](docs/operating.md#limitations) before you expose a server.

- [Requirements](#requirements)
- [Build](#build)
- [Install](#install)
- [systemd](#systemd)
- [A first network](#a-first-network)
- [Check that it works](#check-that-it-works)
- [Upgrading](#upgrading)

## Requirements

- **Linux, x86_64 or aarch64.**
- **Kernel 6.14 or newer, for full hot reload.** Hot reload hands every TLS connection to the kernel (kTLS) so a new
  binary can take it over, and following a peer's TLS 1.3 KeyUpdate needs kernel 6.14. On an older kernel `ircd`
  refuses to start unless you choose one of:
  - `[upgrade] allow_old_kernel = true` in `node.toml`. Hot reload still works. `ircd` logs a warning at start and
    closes a connection whose peer sends a KeyUpdate, instead of rekeying it. That is rare: rustls sends a KeyUpdate
    only near a cipher's record limit, and mesh links use ChaCha20-Poly1305, which has none.
  - `[upgrade] enabled = false`. TLS stays in userspace and there is no hot reload: an upgrade is a restart that drops
    every connection.
- **The `tls` kernel module, loaded persistently.** Without it `ircd` refuses to start with `modprobe tls or set
  upgrade.enabled=false`.

  ```sh
  echo tls | sudo tee /etc/modules-load.d/ircu3.conf
  sudo modprobe tls
  test -d /sys/module/tls && echo loaded
  ```

- **Rust 1.95 or newer, installed with [rustup](https://rustup.rs).** A distribution's `rustc` is usually too old
  (Debian trixie ships 1.85, which cannot build the dependencies). `rust-toolchain.toml` selects the stable toolchain
  once rustup is installed.
- **Build packages.** `aws-lc-sys`, the TLS crypto library, compiles C code. On Debian and Ubuntu:

  ```sh
  sudo apt install build-essential cmake pkg-config curl git
  ```

  On other distributions install a C compiler, `cmake`, `pkg-config`, `curl` and `git`.

The same requirements, with the reason for each, are in
[Linux requirements](docs/operating.md#linux-requirements-running-ircd).

## Build

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # once; then open a new shell
git clone <repository URL> ircu3 && cd ircu3
cargo build --release -p ircd       # or: just build (add --with-gateway, --with-admin or --all for the others)
```

This produces `target/release/ircd`; `--with-gateway` adds `target/release/ircu3-gateway` (only a gateway member needs
it) and `--with-admin` adds `target/release/ircu3-admin`. Build on the architecture you deploy to, or
copy the binaries to servers of the same architecture and C library.

### Docker image

`just docker-build` builds two images from [`docker/Dockerfile`](docker/Dockerfile): `ircu3:test`, which has the
`test-control` endpoints that the test suites need and that must not run in production, and `ircu3:release`. To build
only the release image:

```sh
docker build -f docker/Dockerfile -t ircu3:release .
```

The image contains `ircd` and `ircu3-gateway`, plus test tooling (`ircd-next`, `ircu3-gateway-next`, `policyd`) that a
deployment does not use. Its entrypoint runs `ircd` when `/etc/ircu3/node.toml` exists and `ircu3-gateway` when
`/etc/ircu3/gateway.toml` exists, and refuses to start when both or neither do. Mount your config directory at
`/etc/ircu3`; the paths in the config files are paths inside the container:

```sh
docker run -d --name hub1 --restart unless-stopped --network host -v /etc/ircu3:/etc/ircu3 ircu3:release
```

With `--network host` the listeners and the loopback admin API behave as on a bare-metal install; otherwise publish
the mesh and client ports and see the admin API warning in [Admin API](docs/operating.md#admin-api). The entrypoint
stays PID 1, writes the pidfile `/run/ircd.pid` (`/run/ircu3-gateway.pid` for the gateway), forwards SIGTERM to the
server and exits with it. It sets `node.toml` and `certs/*.key` to mode 0600 unless they are mounted read-only. The
container runs as root, the kernel needs the `tls` module loaded on the **host**, and a server that bootstraps from a
seed needs its mounted directory (or a `network_cache` path) to be writable.

A hot reload inside a container only swaps to another binary in the same container. To move to a new release, replace
the container: its connections drop.

## Install

`just install` does all of this section and the next (the user, the directories with their owners and modes, the
binaries and the systemd units) and is safe to run again after every build: it never overwrites a config or a unit you
edited (a changed unit is put next to yours as `.service.new`). See `contrib/scripts/install --help`. The manual steps
follow.

The steps below put the binaries in `/usr/local/bin`, run the server as an unprivileged user and keep its configuration
in `/etc/ircu3`.

```sh
sudo install -m 0755 target/release/ircd target/release/ircu3-gateway /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ircu3
sudo install -d -m 0755 /etc/ircu3 /etc/ircu3/certs
```

`/usr/local/bin` must be owned by root and not writable by group or others. Hot reload starts the binary at the path
`ircd` was started from (or `[upgrade] binary`) and refuses one that is not owned by root or the server's user, is
writable by group or others, or sits in a directory that is.

### Layout of `/etc/ircu3`

| Path | Content | Owner and mode |
| --- | --- | --- |
| `node.toml` (a hub or leaf) or `gateway.toml` (a gateway) | This server's config. Holds password hashes and the admin token. | `ircu3`, `0600` |
| `network.toml` | The network config this server starts from. Public data (members, pins, links). | `root`, `0644` |
| `certs/<name>.crt` | The mesh certificate, and `client_cert` if you use one. | `root`, `0644` |
| `certs/<name>.key` | The mesh private key, and `client_key`. The server's identity. | `ircu3`, `0600` |
| `*.pass` and other password files (the P10 link `password_file`, a policy `token_file`) | One secret each. | `ircu3`, `0600` |
| `motd.txt` | The message of the day, named by `motd`. | `root`, `0644` |

A relative path in `node.toml` is read from the directory of that file.

`ircd` checks these at start, and a hot reload that would violate one is rolled back:

- it refuses to start when `node.toml` is writable by group or others (`mode & 0o022`), and warns when they can
  read it;
- it refuses to start when a private key (`key`, `client_key`, the key of a joining server) has any group or other
  permission bit (`mode & 0o077`), and likewise a password or token file;
- it refuses an `[upgrade] binary` that fails the ownership and mode rules above.

The admin key file made by `ircd network keygen` must also be `0600`.

### Writable state

The server writes only two things. Both are covered by the unit files, and neither needs `/etc/ircu3` to be writable:

- **`network_cache`**, for a server without `network_config` that bootstraps from `[[seed]]`: the verified signed
  network config. The default is `network-cache.json` next to `node.toml`, which is not writable under the unit's
  `ProtectSystem=strict`, so set `network_cache = "/var/lib/ircu3/network-cache.json"`. It is written through a
  temporary file in the same directory.
- **The pidfile**, `/run/ircu3/<name>.pid` under systemd.

Logs go to standard output, which systemd sends to the journal; `RUST_LOG` (default `info`) filters them.

## systemd

The units are [`contrib/systemd/ircd.service`](contrib/systemd/ircd.service) for a hub or leaf and
[`contrib/systemd/ircu3-gateway.service`](contrib/systemd/ircu3-gateway.service) for a gateway. Install the one that
matches the config file this host has:

```sh
sudo install -m 0644 contrib/systemd/ircd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ircd
```

What the units set, and why:

| Setting | Why |
| --- | --- |
| `Type=notify`, `NotifyAccess=all` | `ircd` sends `READY=1` once it serves. A hot reload starts a successor that is not the process systemd started. Before the old process exits it sends `MAINPID=<successor's pid>` and waits, at most 1 s, until systemd has processed it (`BARRIER=1`, systemd 246 or newer), so systemd never sees its main process exit and stops the unit, successor included. The successor also sends `MAINPID=<its pid>` and `READY=1` itself. `NotifyAccess=all` lets systemd accept those messages from a process other than the main one. |
| `ExecStart=… --config … --pidfile /run/ircu3/<name>.pid`, `PIDFile=` | The pidfile is rewritten by every successor, atomically. A hot reload starts the successor with the same arguments. |
| `RuntimeDirectory=ircu3`, `RuntimeDirectoryPreserve=yes` | Creates `/run/ircu3` owned by the service user. `ircd` and the gateway share it, so it is kept when one of them stops. |
| `StateDirectory=ircu3` | Creates `/var/lib/ircu3`, writable under `ProtectSystem=strict`, for `network_cache`. |
| `User=ircu3` | The server never needs root. |
| `ExecReload=/bin/kill -HUP $MAINPID` | SIGHUP reloads the config as `REHASH` does (the MOTD, `[[oper]]`, `[[client]]`, `[[peer]]` and more; [what a REHASH covers](examples/node-hub.toml)). `$MAINPID` follows a hot reload. |
| `Restart=on-failure` | A crash restarts the server. A clean stop (`SIGTERM`, `DIE`) does not. Without hot reload `RESTART` also stops the process with a failure so that systemd restarts it. |
| `LimitNOFILE=65536` | One descriptor per client and link; `max_clients` defaults to 4096. A hot reload passes the descriptors to the successor, which counts them against its own limit. |
| `KillMode=control-group` | The default, written out: a stop must signal every process of the unit, and after a hot reload the unit's main process is not the one that was started. `KillMode=process` or `mixed` would signal only the main process. |
| `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectControlGroups`, `RestrictNamespaces`, `RestrictSUIDSGID`, `LockPersonality`, `CapabilityBoundingSet=` | The server reads its config and writes only the two paths above, creates no namespaces and runs no setuid programs. With the default ports (all above 1023) it needs no capability; to listen below 1024 add `AmbientCapabilities=CAP_NET_BIND_SERVICE` and the same in `CapabilityBoundingSet=`. |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | TCP and UDP sockets, plus the unix sockets for `sd_notify` and for the control socketpair between the old and the new process of a hot reload. |

These options leave what a hot reload needs alone: the successor is the same binary, started with `exec` by the old
process as the same user in the same unit; the two talk over a socketpair, and the successor can confirm through a
pidfd (`pidfd_open(2)`, which needs no `/proc`) that the old process is gone. The only `/proc` file read is
`/proc/sys/kernel/osrelease`, which `ProtectKernelTunables` leaves readable. Do not add `ProcSubset=pid` or
`ProtectProc=` without testing a hot reload.

The main-pid handover is covered by tests against a stand-in notification socket, and was checked with
`contrib/systemd/ircd.service` under systemd 257 (in a container) across repeated hot reloads: the unit stayed
active and `MainPID` followed each successor. The gateway unit was not run under systemd.

A server that bootstraps from a seed stays in "activating" until a seed answers, and systemd stops it after
`TimeoutStartSec` (90 s by default); `Restart=on-failure` then tries again.

## A first network

Two hubs, `hub1.example.net` and `hub2.example.net`, then a leaf and optionally a gateway. The names are DNS names and
are the member names in the network config; see [Naming servers](docs/operating.md#naming-servers). The commands use
`ircd` as installed above on every host. The admin key signs every change to the network, so create it on a machine
you trust and keep it off the servers.

**1. The admin key.**

```sh
ircd network keygen --out admin.key
# public 3b6a…            the network admin public key (64 hex digits)
```

`admin.key` is written with mode `0600`. Every server's `node.toml` gets the public key as `network_admin_key`.

**2. A mesh certificate for each server, made on that server.** Members trust each other only by pins in the signed
network config, so a self-signed ECDSA P-256 certificate is enough. Its subject alternative name must be the member
name, or the link is refused. Certificate validity dates are not checked.

```sh
cd /etc/ircu3/certs
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj /CN=hub1.example.net -addext subjectAltName=DNS:hub1.example.net \
    -keyout hub1.example.net.key -out hub1.example.net.crt
sudo chown ircu3:ircu3 hub1.example.net.key
ircd pin hub1.example.net.crt
# cert_sha256 5f0c…       the SHA-256 of the certificate
# key_sha256 9d82…        the SHA-256 of its public key
```

`ircd pin` prints the two pins a member may have in `network.toml`, 64 lowercase hex digits each:

- `key_sha256`, the SHA-256 of the certificate's public key (SubjectPublicKeyInfo, DER), is the recommended one. A
  renewed certificate that keeps the key keeps this pin, so certificates can be renewed (also automatically) without
  touching the network config. Without `ircd`:
  `openssl x509 -in hub1.example.net.crt -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`.
- `cert_sha256`, the SHA-256 of the certificate itself, is ircu2's `tls fingerprint`: every renewal changes it, and
  each change is a newly signed config. Without `ircd`: `openssl x509 -in hub1.example.net.crt -outform der | sha256sum`.

A member may list either, both, or several of each (for a rotation); a certificate matching any of them is accepted.
Do the same on hub2. The key never leaves its server; send the pin, which is public, to whoever edits `network.toml`.
Moving to a new key is a membership change: [Rotating a member's certificate or key](docs/operating.md#rotating-a-members-certificate-or-key).

By default the mesh certificate also serves IRC clients over TLS. Give clients their own certificate with
`client_cert` and `client_key` (for example one from a public CA for the name they connect to) before real users
arrive, so that the mesh key stays out of client-facing TLS handling.

**3. `network.toml`**, on the admin machine:

```toml
[network]
name = "ExampleNet"
casemapping = "rfc1459"

[[member]]
name = "hub1.example.net"
id = 1
role = "hub"
key_sha256 = "<hub1's key pin>"

[[member]]
name = "hub2.example.net"
id = 2
role = "hub"
key_sha256 = "<hub2's key pin>"

[[link]]
a = "hub1.example.net"
b = "hub2.example.net"
```

Hubs carry one vote each and the network config changes only with a majority of the votes, so a network of two hubs
needs both to be up to change its config. Three hubs tolerate the loss of one. Copy the file to
`/etc/ircu3/network.toml` on both hubs. Every key is described in [`examples/network.toml`](examples/network.toml).

**4. `node.toml`, one per hub.** Hub 1, which dials hub 2:

```toml
server_name = "hub1.example.net"
server_id = 1                                      # the member's id in network.toml
network_config = "/etc/ircu3/network.toml"
network_admin_key = "<the admin public key>"
cert = "/etc/ircu3/certs/hub1.example.net.crt"
key = "/etc/ircu3/certs/hub1.example.net.key"
mesh_listen = "0.0.0.0:7000"
admin_listen = "127.0.0.1:8080"
client_listen = "0.0.0.0:6697"
motd = "/etc/ircu3/motd.txt"

[[peer]]
name = "hub2.example.net"
address = "hub2.example.net:7000"
```

Hub 2 has `server_name = "hub2.example.net"`, `server_id = 2`, its own `cert` and `key`, and no `[[peer]]`: a link
needs one end to dial. Then, on each hub:

```sh
sudo touch /etc/ircu3/motd.txt
sudo chown ircu3:ircu3 /etc/ircu3/node.toml && sudo chmod 600 /etc/ircu3/node.toml
```

Keep `admin_listen` on loopback: `/state` shows every user's real host and every channel key. `ircd` refuses a
non-loopback `admin_listen` unless `admin_token` is set. The other keys, with defaults, are in
[`examples/node-hub.toml`](examples/node-hub.toml); a leaf differs little ([`examples/node-leaf.toml`](examples/node-leaf.toml)).

**5. Start both hubs.**

```sh
sudo systemctl enable --now ircd
journalctl -u ircd -f
```

**6. Sign the network config and post it.** A server starts from `network.toml`, but the signed chain is what joining
servers fetch and what later changes build on. Until the first signed config is accepted, `GET /network-chain` is
empty. Sign the same file as version 1 on the admin machine, copy `v1.json` (signed, not secret) to a hub and post it there;
both hubs must be linked, because the post needs a majority:

```sh
ircd network sign --key admin.key --out v1.json network.toml
curl -H 'content-type: application/json' --data-binary @v1.json http://127.0.0.1:8080/network-config
# {"accepted":true,"confirmed":true,...}
```

**The `content-type: application/json` header is required.** Without it the admin API answers `415`, because curl would
otherwise send `application/x-www-form-urlencoded`. Add `-H "Authorization: Bearer $TOKEN"` if `admin_token` is set.
A refusal is `409` with the reason (`no majority`, `not newer`, `bad signature`). The tool sets the config's version
to the signing time; to guard against a signing machine with a wrong clock add `--current chain.json` (see
[Config versions](docs/operating.md#network-config-and-membership-changes-networktoml)).

Keep `/etc/ircu3/network.toml` on the hubs equal to the latest config you sign: a server that starts from it uses it
until it receives a signed one.

> **Keep the signed config.** The signed network config lives in the servers' memory. A server that restarts while
> any other member is running (another hub, a leaf or the gateway) takes it back from them. If every server stops at
> once, the network comes back on the unsigned `network.toml` (members and links only, no `[p10]`, grants or operator
> classes), and you post the signed config again (`curl … /network-config` as above, signed with
> `ircd network sign` on the current `network.toml`).
>
> **Run one build on every server.** Until a release fixes the replicated encoding, servers on different builds of
> the same rules version may not understand each other's state or signatures. Upgrade every server together. To start
> over from fresh state, stop every member, services and the gateway included, before starting the hubs again (see
> [Restarting the whole network](docs/operating.md#restarting-the-whole-network)).

### Adding a leaf

A leaf joins by **seed bootstrap**: it needs no copy of `network.toml`, only the admin public key and the address of a
running member, and it verifies what it fetches. The full procedure is
[Joining a new server](docs/operating.md#joining-a-new-server).

1. On the leaf, create its certificate as in step 2 (`leaf1.example.net`) and take its key pin (`ircd pin`).
2. On the admin machine, add the member and its links to `network.toml`, sign the next version against the running
   chain and post it:

   ```toml
   [[member]]
   name = "leaf1.example.net"
   id = 101
   role = "leaf"
   key_sha256 = "<leaf1's key pin>"

   [[link]]
   a = "leaf1.example.net"
   b = "hub1.example.net"

   [[link]]
   a = "leaf1.example.net"
   b = "hub2.example.net"
   ```

   ```sh
   curl -s http://127.0.0.1:8080/network-chain > chain.json        # on a hub; copy it to the admin machine
   ircd network sign --key admin.key --current chain.json --out v2.json network.toml
   curl -H 'content-type: application/json' --data-binary @v2.json http://127.0.0.1:8080/network-config   # on a hub
   ```

   Members are listed by ascending `id`. Add `-H "Authorization: Bearer $TOKEN"` to both `curl` calls when the hub has
   an `admin_token`.

3. On the leaf, write `/etc/ircu3/node.toml` without `network_config`, as owner `ircu3`, mode 0600:

   ```toml
   server_name = "leaf1.example.net"
   server_id = 101
   network_admin_key = "<the admin public key>"
   network_cache = "/var/lib/ircu3/network-cache.json"
   cert = "/etc/ircu3/certs/leaf1.example.net.crt"
   key = "/etc/ircu3/certs/leaf1.example.net.key"
   mesh_listen = "0.0.0.0:7000"
   admin_listen = "127.0.0.1:8080"
   client_listen = "0.0.0.0:6697"

   [[seed]]
   address = "hub1.example.net:7000"

   [[seed]]
   address = "hub2.example.net:7000"
   ```

4. `sudo systemctl enable --now ircd`. The leaf fetches and verifies the chain from a seed, writes `network_cache`,
   dials its seeds and joins. The hubs need no `[[peer]]` for it. Later starts use the cache and contact no seed.

### Adding a gateway

A gateway is a mesh member of role `gateway` that runs `ircu3-gateway` and links to GNUWorld or an ircu2 network over
P10. Its certificate, `network.toml` additions, `gateway.toml`, P10 link password and the P10 side are in the
[gateway quickstart](docs/gateway.md#quickstart). Run it with `ircu3-gateway.service`, with `gateway.toml` in
`/etc/ircu3` and the password files owned by `ircu3`, mode 0600.

## Check that it works

**The admin API.** On each server:

```sh
curl -s http://127.0.0.1:8080/summary | python3 -m json.tool | head -40
```

A healthy server shows `"ready": true` and `"majority": true`. `net_version` is the accepted config's version once you
have posted one, and `net_members` lists every member. `links` has one entry per mesh link, with the protocol version it
runs. `"visible_to_network": false` on a ready server means other servers do not show its users; `ircd` logs a warning
when that lasts 30 s.

**Monitoring (optional).** To watch the network in Prometheus and Grafana, add a `[metrics]` table to each server's
`node.toml` (off by default) and restart or upgrade the server:

```toml
[metrics]
listen = "127.0.0.1:9615"   # GET /metrics only; a non-loopback address needs token = "..."
```

`curl -s http://127.0.0.1:9615/metrics | grep -E '^ircu3_(ready|majority|member_reachable)'` should show `1`s. The
metric list, a scrape config and a Grafana Node Graph of the mesh are in
[Metrics (Prometheus)](docs/operating.md#metrics-prometheus).

**A client.** Connect to a server's TLS port, 6697. The certificate is self-signed unless you configured
`client_cert`, so in irssi:

```text
/connect -tls -notls_verify hub1.example.net 6697
```

Connect a second client to the other hub, join the same channel and talk across servers.

**Operator.** Make a password hash. `ircd hash-password` reads stdin to the end and prints an argon2id string; this keeps
the password out of the process list and the shell history:

```sh
read -rsp 'Password: ' pw; echo; printf '%s\n' "$pw" | ircd hash-password; unset pw
```

Add an operator to `node.toml` on each server where the operator should be able to log in. The `class` must exist in
the signed config; without any `[oper_class.*]` table the network has `helper`, `oper` and `admin`:

```toml
[[oper]]
name = "alice"
password_hash = "$argon2id$…"
hosts = ["*@*"]            # user@host masks; narrow this to your own addresses
class = "oper"
```

Then `sudo systemctl reload ircd` (SIGHUP, as `REHASH`) and, as a client, `/OPER alice <password>`. See
[Operators](docs/operating.md#operators).

**LINKS and MAP.** Head-in-sand is on by default, as in IRCu: `LINKS` and `MAP` are disabled for ordinary users and show
the real servers to operators. After `/OPER`, `/LINKS` lists the servers, and `/MAP` draws the configured links with
their state. Both lists should show every member you started.

## Network admin UI (optional)

`ircu3-admin` is a web UI for the network's operators: a live map of the mesh (every member, every link with its state
as both ends report it), an editor that signs and applies the network config with compare-and-swap, the config's
history, sign-in with roles and an audit log. It runs on one hub's host and talks to that hub's admin
API only. `just build --with-admin` builds it and `just install` installs it with its own system user `ircu3-admin`,
`/etc/ircu3-admin` and [`contrib/systemd/ircu3-admin.service`](contrib/systemd/ircu3-admin.service) (not enabled).
Write `/etc/ircu3-admin/admin.toml` from [`examples/admin.toml`](examples/admin.toml), start it with
`sudo systemctl enable --now ircu3-admin`, and reach it through an SSH tunnel; the steps and its security model are
in [Network admin UI](docs/operating.md#network-admin-ui-ircu3-admin). A network that does not install it does not
need it.

## Upgrading

### Hot reload

Build the new release, put the binary in place, and ask the running server to switch to it. `just build && just
install` does the first two steps for both binaries; by hand:

```sh
sudo install -m 0755 target/release/ircd /usr/local/bin/ircd.new
sudo mv /usr/local/bin/ircd.new /usr/local/bin/ircd          # a plain cp onto the running binary fails: text file busy
sudo -u ircu3 ircd upgrade --config /etc/ircu3/node.toml
# upgrade 1765531234567-812-1 succeeded: pid 812 -> 9431 (ircd 0.1.0), frozen 4 ms
```

For a gateway use `ircu3-gateway upgrade --config /etc/ircu3/gateway.toml`. Run the command as `ircu3`, since it reads
the mode 0600 config to find the admin API and token. It waits up to 60 s (`--timeout`) for the outcome.

What to expect:

- No client is disconnected, no mesh link drops, no line is lost; connections freeze for a few milliseconds
  (`max_freeze_ms`, 500 by default, is the limit).
- The new process loads `node.toml` and its certificates afresh, like a `REHASH`, so a config change is applied by the
  upgrade. `server_name`, `server_id` and the network name must not change.
- systemd shows the new main PID, and the unit stays active. Operators get
  `*** Notice -- <server> hot reloaded (<build>, frozen <n> ms)`.
- The unit file is not part of a hot reload: after changing it, `systemctl daemon-reload` and a restart (which drops
  connections) apply it.

**Rollback.** If the new binary does not start, cannot read the state, declines or is not ready in time, the upgrade is
rolled back: the new process is killed and the old one carries on as before. `ircd upgrade` exits non-zero and prints the
reason, and nothing needs undoing. To go back to the previous release after a successful upgrade, install the previous
binary and run `ircd upgrade` again. A build speaks the mesh protocol of its own release and the one before, so go
back one release at a time, and note that the network's active rules version cannot be lowered (see below).

An upgrade of a server with TLS connections needs kTLS: with `[upgrade] enabled = false` it is rolled back.

### Rules versions and network config changes

- A network moves to a new **rules version** only after every member runs a build that supports it, and the move
  cannot be undone. Upgrade the members one at a time by hot reload; no signing is needed. See
  [Rules versions](docs/operating.md#rules-versions).
- **Network config changes** (members, links, network-wide settings) are signed by the admin and posted to any
  server, independently of a binary upgrade; see
  [Network config and membership changes](docs/operating.md#network-config-and-membership-changes-networktoml).
  Edit the config the network runs, not a local copy that may be stale: `ircd network edit` fetches it from a
  member, opens it in your editor, shows what your change does (with warnings), signs it with `./admin.key` and
  posts it:

  ```sh
  ircd network edit --key admin.key --ssh hub1.example.net --token-file hub1.token
  ```

  Or keep the file in a working directory (or under version control): `pull` writes it, `push` signs and posts it.

  ```sh
  ircd network pull --ssh hub1.example.net --token-file hub1.token   # writes network.toml, network.base.json
  $EDITOR network.toml
  ircd network push --key admin.key --ssh hub1.example.net --token-file hub1.token \
      --copy root@hub1.example.net:/etc/ircu3/network.toml network.toml
  ```

  `--ssh` reaches the member's admin API (which listens on 127.0.0.1) through an SSH tunnel; `--copy` copies the
  file to the members' `/etc/ircu3` once it is accepted, so a member that starts from disk starts from it; `--dry-run`
  signs without posting. The post carries `If-Match` on the config the edit started from. If someone changed the
  network's config in the meantime the member refuses it (nothing changes), and the command prints what changed on
  the network and how your file differs from the running config: `edit` offers to reopen the editor to redo the edit
  on the new config, after `push` pull again and redo the edit. After an accepted post it reads the chain back and
  reports whether the config was applied, applied over a change posted at another member at the same moment
  (showing the change it undid), or overtaken by such a change; see
  [Editing the running config](docs/operating.md#editing-the-running-config-pull-edit-push).
  These replace `contrib/scripts/netconfig-deploy` with the same options and environment variables:
  `ircd network pull` for `netconfig-deploy pull`, `ircd network push` for a deploy.
- The order of a rolling upgrade, and how builds of different releases link, are in
  [Upgrading](docs/operating.md#upgrading); the mechanism, its limits and the Docker test builds are in
  [Hot reload](docs/operating.md#hot-reload).
