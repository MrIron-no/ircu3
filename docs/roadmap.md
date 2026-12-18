# Roadmap

What is planned after the first release. Changes that have shipped are listed in the changelog.

- **An admin web interface.** Login by challenge-response with the admin key (the private key stays on the admin's
  machine), the whole mesh's health through one server (an admin query routed over the mesh to every member), and
  a config editor that shows the diff against the current head, signs in the browser (the canonical encoding built
  in WebAssembly) and follows the rollout on every member.
- **Keep the signed network config on disk.** Each server writes the verified signed chain to a state file whenever
  a new config applies, and on start uses it when it verifies against the admin key and is newer than
  `network.toml`. Today the chain lives only in memory: a restart of every server at once comes back on the unsigned
  `network.toml`, and the admin posts the signed config again.
- **Prometheus metrics.** An opt-in `GET /metrics` on the admin listener (Prometheus text format, behind the
  admin token or a read-only metrics token): watermark lag, soft-split servers and their netsplit countdown, held
  messages, links held down, heal back-off, checkpoints and log size, Hydra promotions and leases, the P10 link and
  gateway lease, clients, channels, SendQ, registration-check and SASL latency. With an example Grafana dashboard
  and alert rules in `contrib/`.
- **FreeBSD, with hot reload.** A `freebsd` module in `crates/platform`: kernel TLS through `ktls(4)`
  (`TCP_TXTLS_ENABLE` / `TCP_RXTLS_ENABLE`, control records for alerts and KeyUpdate), a capability probe
  (`options KERN_TLS`, `kern.ipc.tls.enable`), process descriptors and kqueue in place of pidfd, an rc.d
  script with `daemon(8)` in place of systemd notification, and TCP keepalive in place of
  `TCP_USER_TIMEOUT`. First step: check whether FreeBSD's kTLS receives TLS 1.3 and can follow a peer's
  KeyUpdate; without that, a connection whose peer rekeys is closed, as on Linux before 6.14. macOS stays
  without TLS hot reload: it has no kernel TLS.
- **A size bound on the event history during splits.** Checkpoints prune it, but none is taken while a heal waits
  for side states, so a long split on a busy network grows it with the event rate.
- **Cheaper state copies.** Persistent maps or shared `Arc<State>` snapshots, so a service member reading the
  final state does not copy the whole state, plus a profiling pass.
- **A network CA (opt-in).** The signed network config carries the network's own CA certificate, and a member is
  accepted when its certificate chains to that CA and its SAN names the member, as an alternative to per-member pins.
  Short-lived certificates then rotate without a config change. Trust stays with the network admin, who signs the
  config holding the CA; public CAs play no part.
- **A spanning-tree optimisation** for large meshes.
- **SQUIT/CONNECT** for the mesh, and per-grant rate limits for service members.
