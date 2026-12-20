# Hot reload: handover with kTLS

`ircd upgrade` replaces the running binary without dropping a client or a mesh link. Linux only: the TLS state of
every connection lives in the kernel (kTLS), so the descriptor can move to the new process with `SCM_RIGHTS`, and
there is no userspace fallback. The measured freeze is a few milliseconds. The kTLS handover was first validated in
`spikes/ktls-handover/REPORT.md`.

## Approach
- Install kTLS at the end of every handshake (client and mesh), not at freeze time (rustls may hold half-read
  records). `CorkStream` avoids reading past the handshake.
- Hand mesh links over instead of redialling.
- The old process spawns the new one over an inherited socketpair.
- The process keeps the TLS traffic secrets, passes them in the handover blob and follows a peer's TLS 1.3 KeyUpdate
  with a new `setsockopt(TLS_RX/TX)` (HKDF-Expand-Label). Kernel rekey support needs Linux 6.14 or newer, so start-up
  with `[upgrade] enabled` refuses older kernels unless `allow_old_kernel` is set; there a peer's KeyUpdate closes that
  one connection cleanly.

## Handover protocol
Trigger: SIGUSR2, `POST /upgrade` (202 + id), or `ircd upgrade` (posts, polls `GET /upgrade/status`).
1. **Spawn**: socketpair; spawn `[upgrade] binary` (default: absolute argv[0]) with `IRCU3_HANDOVER_FD=3`.
2. **Hello**: new → `Hello{control_ver, formats, build, pid}`; old → `Offer{format, build, server_id,
   rules_active, rules_max_advertised}` or `Refuse`.
3. **Compat**: new loads config/certs, checks identity unchanged; refuses if its `SUPPORTED_MAX_RULES` <
   `rules_active` (and by default < advertised max) → `Accept`/`Decline`.
4. **Drain** (≤ `drain_ms` 1000): stop accepting (backlog holds), finish TLS handshakes and auth tasks; drop
   pending mesh handshakes (redialled).
5. **Freeze**: `LinkCtl::Park` → each task stops at a write boundary and returns `Parked{stream, unsent}`; actor
   drains `Bytes` until all parked; leftovers appended to `unsent`; pending handshakes dropped, running auth
   aborted and recorded for reissue; admin in flight → 503.
6. **Send state**: chunked blob + sha256; fds in batches ≤ 253; `Sent{blob_sha256, node_state_hash, frozen_at}`.
7. **Ready**: new decodes, checks `State::hash`, builds tasks unpolled → `Ready` or `Abort`.
8. **Commit**: old sends `Commit`, lets its admin API answer the requests in flight (≤ 1 s; the `POST /upgrade`
   answer may not be written yet) and closes its admin connections, then `exit(0)` — no ERROR lines, no
   shutdown/close_notify, nothing closed on any IRC or mesh connection.
9. **Resume**: new polls, records `freeze_ms`, rewrites pidfile, sd_notify `MAINPID`+`READY`.

Atomicity: old resumes only if it hasn't sent `Commit` (SIGKILLs and reaps the child first, respawns tasks from
`Parked`). New serves only after `Commit`, or EOF after `Ready` with a pidfd confirming old is dead.
`max_freeze_ms` 500 (¼ of the reachability timeout) → abort and resume. A crash of the new process after Commit
is an ordinary crash.

## Blob (`HandoverState`, `ircd/src/handover/state.rs`)
`server: Server` (Node keeps origin/incarnation, `next_seq`, HLC, log, links, timers — peers see no restart);
cfg fields replaced by freshly loaded config (like REHASH), `max_rules_version` from the new binary (reaches peers
via beacons); runtime records for clients (ConnId, fd index, `TransportKind{Plain,KtlsTls12,KtlsTls13}`, unsent,
peer addr), links, listeners, counters, absolute timers, `pending_auth` (reissued), clock origin
(CLOCK_MONOTONIC raw) + test-control wall offset, `last_upgrade`. Not carried: admin keep-alives, admin waiters,
dial backoff. New listeners are bound; removed ones closed.

**Peer capability after a reload.** Because links and the incarnation survive, a reloaded node's peers never get a
new `Hello`: the `Hello` each link stored keeps the old binary's `max_rules_version`. Anything that depends on what
the peer's binary can decode must therefore read the peer's latest advertisement of that incarnation (Hello, then
every beacon: `RulesGate::advertised_by`), never the stored `Hello`. `Node::flood_capable` (the message kinds and query frames
that need a rules version) does so. The values read from a `Hello` only at the
moment it arrives (seq vector, readiness, branch, the pruning claim) are not affected.

**Mesh protocol after a reload.** Each link keeps the protocol version it negotiated (the decoder travels in the
blob). When the new binary speaks a newer protocol, it offers its range on each link at its first ticks and moves every
link whose peer speaks it too to the newest common version in-band, without a reconnect (`node/renegotiation.rs`,
mesh-protocol.md "Renegotiation after a hot upgrade"). A switch pending at the freeze travels with the link and
completes in the successor.

## Edge cases
- TLS 1.2 via kTLS (AES-GCM, ChaCha20; 5.11+) — no KeyUpdate; renegotiation → same clean close.
- Plaintext fds passed as is.
- kTLS install failure with `upgrade.enabled` → connection refused + counted; startup without the `tls` module →
  refuse to start ("modprobe tls or set upgrade.enabled=false").
- KeyUpdate: on EIO, one `recvmsg` with `TLS_GET_RECORD_TYPE`: 21 close_notify → EOF; 22 → close "TLS key update
  not supported", counter `ktls_keyupdate_closed`.
- Mesh pins ChaCha20-Poly1305 → no AES-GCM confidentiality-limit KeyUpdates.
- Split semantics: Partition/Merge state lives in Node/State and is carried; the freeze cap keeps the window far
  below the reachability timeout, so no QUIT or Partition.
- The first move to a build that supports hot reload is a normal restart.

## Server notice

- A completed hot reload is a network event for operators: `*** Notice -- <server> hot reloaded (<build>, frozen <n>
  ms)` under `SNO_NETWORK` (the mask of `Net junction`/`Net break`, in every operator's default mask). IRCu has no
  equivalent (a binary swap is a restart there); an ircu3 extra, on by default (oper-only
  information under an existing snomask), and suppressible per server: `reload_notices = false` in `node.toml`
  (`ServerConfig::reload_notices`) hides it from that server's operators.
- **Path**: `Runtime::adopt_with` (not on a rollback), once the connections are adopted, feeds the server
  `ServerInput::HotReloaded { build, freeze_ms }` (`handover::upgrade::BUILD`, the adopted `LastUpgrade::freeze_ms`).
  The server (`irc/src/server/reload.rs`) holds it until a view flush with the node Ready, then
  emits a `ServerReloaded { build, freeze_ms }` event (payload 40, no session, no state change); every server
  notices its operators when the event is inserted (its own included), unless the event was stamped more than
  `RELOAD_NOTICE_MAX_AGE_MS` (60 s) before it arrived (a heal after a long split replays old reloads silently). An
  event rather than a mesh frame: it rides the existing replication and needs no new frame kind (an unknown frame
  closes a link of an older build).
- The sim's `World::handover` does not announce itself; `World::hot_reloaded` feeds the input as the runtime does.
- Tests: irc `commands/tests/reload_notices.rs` (`a_hot_reload_is_noticed_from_the_event`,
  `reload_notices_can_be_switched_off`, `a_rules_activation_is_noticed_once`), node `tests/parity.rs`
  (`reloaded_is_an_event_without_a_session`), ircd `config.rs` (`reload_notices`).

## Upgrading a halted node out of the rules halt

- **Case**: a member restarted with a stale `node.toml` (`max_rules_version` below the active version)
  halts on the first `ActivateRules` it ingests (`unsupported rules version`). That is by design: it cannot run that
  version. But the hot reload with the fixed `node.toml` that the halt asks
  for did not clear it; the node stayed halted (no events, injections refused) until a restart.
- **Change**: `Node::replace_config` (the handover's restore, `Server::restore`) lifts the halt when it was the rules
  halt and the new `max_rules_version` supports the active version (`rules_gate::halt_lifted`). A halted node kept
  ingesting, relaying and acking, so its state is current; it acts again (activation, restart detection, Partitions,
  acks) from its next tick, and its beacons advertise the new maximum. The other halts ("removed from network", an
  unbacked network config) are not lifted by a config change. A restart with the fixed `node.toml` already worked (the
  node rejoins from genesis); a reload that still does not support the active version is refused before this point
  (`RulesBelowActive`), so the halt stays.
- **Tests**: node `hot_reload_supporting_the_active_version_lifts_the_rules_halt`,
  `hot_reload_does_not_lift_other_halts` (tests/rules.rs); simulator campaign `activation_kill_tap_old`.
