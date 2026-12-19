# Policy API (replaces IRCu's iauth)

Instead of iauth's stdin/stdout protocol, a node asks a service through an HTTP API that returns a standardised
decision: set account, set nick, refuse the connection and so on. The `authenticate` hook (SASL) is built, with
**mutual TLS as caller authentication**; it is the only SASL backend. The other hooks (`register`, `connect`,
`attach`/`resume`, `nick`) are proposals and are described here as such.

## Summary
Each node calls its own configured service: **JSON over HTTPS**, mutual TLS with the node's mesh certificate, versioned
`/v1/`. Every answer is one decision object (`allow` or `deny`, an IRCu-style reason, and `set{}` effects validated by
the node), so the network decides once on the owning server through the log. Off by default (IRCu without iauth).

The built hook is **`authenticate`**: one call per SASL step. Not built: `register` (one call per connection before registration completes, with
fail-open or fail-closed per service), `connect` (before DNS and ident), `attach`/`resume` (Hydra and resume checks),
`nick`, and a push API (kill, account change, removing an operator grant).

## Operator grants
Services may make a user an operator of **any** class of the signed network config (`[oper_class.<name>]`), with an
optional scope narrower than the class's: the account backend's login result carries `oper: {class, scope}` (in ircu3
today `AuthResult::Success`, applied by the owner server right after the introduction, or at once for a login after
registration; a refused grant does not fail the login). Not for SASL `EXTERNAL`. The ircd never removes a services'
grant (not at logout, not when its class changes or goes: it then has no privileges). Still to design with this API:
the hook by which services **remove** a grant (or change its class) for a registered user, e.g. a push-API call next
to kill/account that makes the owner server emit `UserMode Deoper`/`Oper`. Until then a test network
can clear one with test-control `/inject`.

## Reference service and fakes
`crates/harness/src/bin/policyd.rs` (axum): allow-all default; `--rules rules.toml` (match hook/IP/CIDR/nick
glob/account → decision, delay, status or hang); accounts for PLAIN (argon2), SCRAM-SHA-256, EXTERNAL; test control
`POST /_script`, `GET /_requests`; optional docker container. Sim: `WorldOptions::policy` with a deterministic
responder at virtual time (like `SimLookup`); proptest: arbitrary decisions never panic or produce an invalid
`UserRegister`.

## The authenticate hook (built)
The policy service is the only SASL backend: a `node.toml` with `[[account]]` fails to load in every build, naming
`[policy]`. The first service is Undernet's cservice-api (`POST /irc/v1/sasl`, `GET /irc/v1/info`). What holds:
- **Config** `[policy]`: `endpoints` (replicas, failover in order), `server_cert_sha256` (one or a list) and/or
  `ca_file`, `client_cert`/`client_key` (default the mesh `cert`/`key`), `token_file`, `timeout_ms` 5000 (per
  attempt), `max_inflight` 64, `sasl_mechanisms` `["PLAIN","EXTERNAL"]`. Without `[policy]` the node has no SASL backend
  (`auth::NoSasl`) and offers no `sasl` capability, as ircu2 while no SASL server is linked (`sasl_available`):
  `CAP REQ :sasl` is `NAK`ed and `AUTHENTICATE` ignored. `crates/host/src/policy/{mod,wire,client}.rs`,
  `PolicyAuth: AuthBackend`.
- **Caller authentication is mutual TLS 1.3 with the node's mesh certificate**; the service pins the members'
  certificates (the signed network config's pins) and fails the handshake (or answers 403) otherwise. The node pins
  the service's certificate (may be self-signed) and/or verifies it against `ca_file`. A bearer token
  (`token_file`, 0600) is optional and off by default, only for a TLS-terminating proxy. `http://` only to loopback
  (or in test-control builds).
- **Wire**: request `{v:1, request_id, server, conn:{ip, tls?:{cert_sha256?}}, user:{nick}, sasl:{mechanism, step:0,
  data}}` (`data`: the whole client response in base64, `""` when empty); answer `200 {v:1, decision:"allow",
  set:{account:{name, id?, flags?}, oper?:{class, scope?}}}` or `200 {v:1, decision:"deny", reason}` (reason to the log
  only); `400 {v:1, error}` for a malformed request. `scope` is `"network"`/`"global"` (the class's own) or a list of
  member names. TOTP is the service's business: GNUWorld's rule, the PLAIN password's last space-separated token is
  the code; EXTERNAL's response is `<username> [<code>]` (ircu3 now passes a non-empty EXTERNAL authorization
  identity to the backend).
- **SASL always fails closed** (unlike the proposed `on_error` for `register`): transport error, timeout, non-2xx,
  bad JSON, an unknown `set` key (or unknown key in `account`/`oper`), another version or decision (no `challenge`
  yet), allow without an account, or an account name failing `rules::valid_account` (ACCOUNTLEN 12) is `904`, logged
  with the request id and the reason (never the password; `Debug` redacts PLAIN data, the token and TOTP codes). No
  caching. The admission bounds (`auth::Admission`): `max_inflight` at once, 64 waiting,
  4 of those per address (IPv6 `/64`), beyond that `904` at once.
- **Effects**: the account as with any SASL login; `set.account.id` and `set.account.flags` (ircu2's `acc_id` and
  `acc_flags`, 0 or absent for none) ride in `AuthResult::Success { account_id, account_flags }`: a login before
  registration's introduction carries both with the account (as ircu2's `N` line carries `account:id:flags`), a
  login after registration's `UserAccount` too (`AC <user> <account> <id> <flags>`). Clients never see the flags;
  the replicated user holds them (`/state`), and the P10 border passes them on. cservice-api sends no `flags` yet
  (its `SASLAccount` has `name` and `id`): to pass them it needs an optional `flags` field (an unsigned integer) in
  `set.account`. `set.oper` becomes
  `OperGrant::Service { class, scope }` exactly as services' grants (never for EXTERNAL). The `sasl` capability is
  offered only with a backend, listing its mechanisms.
- **Hot reload**: a request in flight is recorded (`PendingAuth`) and reissued by the successor with the **same
  request id** (`{server}-{conn}-{attempt}`): connection ids and attempts survive the handover. The service may see a
  request twice and answers both alike; the client sees one answer.
- **Account lookup** (built): `GET <endpoint>/v1/account/{name}` (cservice-api's `/irc/v1/account/{name}`; the name
  percent-encoded, every byte but RFC 3986's unreserved ones), same transport, pins, token and timeout as the hook.
  Answer `200 {v:1, account:{name, id}}` (unknown fields ignored; `name` canonical, a valid account name) or `404`
  for no such account; anything else (another status, version or body, a transport error, a timeout) is
  unavailable. It serves service members' `account.lookup` (service-members.md §6): a member with `[policy]`
  answers their `RemoteRequest::AccountLookup` from it (`PolicyAuth::account_lookup`, `wire::account_answer`).
- **Fake**: `crates/harness/src/bin/policyd.rs` (`ircu3_harness::policyd`) speaks the same wire with the same mTLS
  pin check; every Docker test network runs one and renders `[policy]` (docs/testing.md). ircd's whole-runtime tests
  use `crates/host/src/policy/fake.rs` (the same wire on a loopback `http://` sidecar endpoint) through `PolicyAuth`;
  the simulator answers SASL from its own deterministic table (`WorldOptions::accounts`).
