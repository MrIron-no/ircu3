# Joining from a seed peer (bootstrap without a copied `network.toml`)

Code: the joiner's side in `crates/bootstrap` (`ircu3-bootstrap`: fetch, verify, choose among seeds, the cache file
and keeping it current), shared by the ircd (`crates/host/src/bootstrap.rs`, `crates/host/src/config/seed.rs`) and
service members (`crates/service/src/bootstrap.rs`, `crates/service/src/config.rs`); the seed side in
`crates/host/src/runtime/link.rs` (`serve_bootstrap`) and `crates/host/src/tls.rs` (ALPN).

## Problem

A node needs a trust anchor before it can link: the member list and every member's certificate or key pins, so that
mutual TLS on the mesh can pin its peers. Until now that was `network_config = <network.toml>`, a file the operator
copied to every new server and kept in step with the signed config by hand. After start-up a node follows the
replicated, admin-signed config chain (`State::network_chain`, split-semantics.md B1/A2); only the first step needed
the file.

## Approach

`node.toml` may leave out `network_config`. It then pins `network_admin_key` (as every node already may) and names one
or more seeds:

```toml
network_admin_key = "<64 hex digits>"
network_cache = "/var/lib/ircu3/network-cache.json"   # optional; default: network-cache.json next to node.toml

[[seed]]
address = "hub1.example.net:7000"
# name = "hub1"                                       # optional: the member the seed must authenticate as
```

`[[seed]]` is a new table rather than a reused `[[peer]]`: a `[[peer]]` names a member and is validated against a
member list the joiner does not have yet, and a seed is not necessarily a link neighbour. A seed's certificate is not
pinned in node.toml: it is verified only through the signed config (below).

### Protocol: a pre-member request on the mesh port

No new listener and no new HTTP endpoint. The joiner opens an ordinary mesh TLS 1.3 connection to the seed (same
version, same cipher suite), presents its own mesh certificate as the client certificate, and offers the ALPN protocol
`ircu3-bootstrap/1`. Mesh dialers offer no ALPN, so existing links are unchanged and a seed of an older build simply
does not select it (the joiner reports "the seed does not serve ircu3-bootstrap/1").

- **Seed**: its TLS acceptor is the mesh acceptor, with its usual pinned client-certificate check (`Pins::identify`:
  a pin and the SAN of a member of its current effective network). If the handshake selected the bootstrap ALPN, the
  acceptor does not run a link: it asks the actor for `State::network_chain` (`Command::NetworkChain`), writes one
  frame (4-byte big-endian length, then JSON `{"chain": [...]}`, at most 16 MiB) and closes. Membership is enough; the
  joiner need not be a link neighbour of the seed.
- **Joiner**: during the handshake it accepts any server certificate but verifies the TLS 1.3 handshake signature
  (the seed holds the key of the certificate it shows) and records the certificate's SHA-256. It then reads the frame
  and trusts nothing in it until all of the following hold, in this order:
  1. `netconfig::verify_chain` accepts the chain: every `Signed` entry is signed by the admin key of its parent config
     (a root by its own key), versions ascend, `Merged` entries are recomputed, and none reconciles unrelated roots.
  2. **Every** root of the chain (every `Signed` entry without a parent) carries the pinned `network_admin_key`. Not
     only the first: a `Merged` entry over an unrelated root would otherwise bring a foreign root in. Steps 1 and 2 are
     `netconfig::verify_chain_rooted`, the same check the node applies to snapshots, Merge side states and its
     adoption backstop (`rebase::rooted_at`), split-semantics.md "Trust in the config chain".
  3. The head config lists this server under its `server_name` with its `server_id` and with a pin matching its own
     mesh certificate (`cert_sha256` or `key_sha256`).
  4. The seed's recorded certificate is pinned by a member of that verified config (its SHA-256 a `cert_sha256` or
     its public key's a `key_sha256` of the member; the one `[[seed]] name` names, if given), and that member is not this server. Otherwise the seed
     is abandoned and its reply discarded.

  Every seed of the round is asked (`bootstrap::choose`). A seed's answer counts when its
  chain passes steps 1-2 and its certificate passes step 4 against **its own** head. The highest of those heads (by
  version; the first answer on a tie) is the config, and it must pass step 3: if the newest head does not list this
  server, nothing is adopted, not even an older head that still does. The seeds kept (and later dialled) are those the
  newest head still pins as the same member; a seed it no longer pins was removed by a newer config another seed
  served and is abandoned with its head. A round that verifies nothing is retried with backoff (1 s, doubling to
  30 s), logging each seed's reason, so a joiner may start before the admin signs it in.

### Persistence

The verified chain and the seeds' members are written atomically to `network_cache` (JSON `{"chain": [...],
"seeds": [{"address", "name"}]}`), readable and writable by its owner only (mode 0600). Every later start — and `REHASH`, and the successor of a hot reload — loads the
cache instead of contacting a seed: the chain is verified again against the pinned key (steps 1-3 without the
certificate), and its head is the start-up network (TLS pins, dial targets). While the node runs it compares its
chain with the cache every 5 s and rewrites the file when it adopted a newer config that still lists it, so a restart
pins the current members. A cache that no longer verifies (another admin key, this server removed) refuses the start
with a message naming the file; deleting it bootstraps from a seed again. With the cache present the seeds are not
contacted, so a restart works while they are down.

### Dialling: no hub-side `[[peer]]`

Each verified seed becomes a dial peer of the joiner (`[[peer]] name = <member it authenticated as>, address = <seed
address>`), unless node.toml already has a `[[peer]]` for that member. It is dialled like any peer: only if it is a
link neighbour in the signed config. The hub accepts the connection because the joiner is a member and a link
neighbour of the signed config — no `[[peer]]` for the leaf is needed on the hub. A seed added to node.toml later
without `name` is matched through the cache by address; if the cache has no entry for it, it is logged and not
dialled until the cache is written from it again (or give it a `name`).

The node layer does not change: once started from the cache the node joins exactly as a node started from a
`network.toml` does (link, snapshot or replay, then follow the chain).

### Service members

A service member (service-members.md) bootstraps the same way. Its `service.toml` takes the same keys as `node.toml`
(`network_admin_key`, `[[seed]]`, `network_cache`, with the same default cache path and the same errors, and refused
next to `network_config`). The library call `ServiceConfig::load_or_bootstrap` runs the bootstrap when there is no
cache and then loads from it; the checks are the ones above, with one more in step 3: the head config must list the
service with role `service`. A config that lists it otherwise is not adopted, and the round is retried as when the
joiner is not signed in yet. Verified seeds become the service's dial addresses, as for a node. While the service
runs, its runner compares the chain it runs with the cache when the membership changes and every 5 s, and rewrites
the file under the same rule as the ircd (newer, and still listing the member).

## Security argument

- **Trust anchor.** The only anchor is the pinned `network_admin_key` (a public key). Nothing from the seed is used
  before the chain verifies under it; a seed cannot invent members, certificates, links, oper classes or features
  without the admin's signature. A chain under another key, an altered config, a missing or wrong signature, or a
  foreign root merged in are refused (unit tests in `crates/host/src/bootstrap/tests.rs`; for service members `crates/service/tests/seed.rs`).
- **Seed authenticity is checked after the fact, but before use.** The TLS handshake proves the seed holds the key of
  the certificate it presented; step 4 proves that certificate is a member's pin in the verified config. A
  man-in-the-middle presenting its own certificate fails step 4 even if it relays a genuine chain, and its reply is
  discarded. The joiner never links on the bootstrap connection: its real links use the normal pinned TLS from the
  verified config.
- **Disclosure.** The seed answers only a client that completes mutual TLS with a certificate pinned by the seed's
  current config, i.e. a member (the joiner was added by the admin before it can bootstrap). The chain (member names,
  pins, optional addresses, oper classes) is therefore not served to the public; a scanner gets a failed
  handshake. The same data is already visible to every member.
- **Self-check.** Step 3 compares the config's pin for this server with the certificate it actually holds, so a node
  never starts under a config that pins someone else's key for its name.
- **Rollback.** A seed (a stale member, or one the admin has removed but that still runs) could hand out an older
  chain that still lists the joiner. The joiner asks every seed and takes the newest verified head any of them
  served; a seed the newest head no longer pins is abandoned, and if the newest head no longer lists the joiner, no
  older head is taken. What remains: when every seed reached serves the same stale head, there is no freshness proof
  (a signed config carries no expiry), so the joiner starts from it and catches up from the network as soon as it
  links (snapshot adoption never takes the config back, `rebase::load`); the cache is rewritten with the newer chain.
  A removed joiner cannot be re-admitted this way: its peers refuse its certificate under the current config.
- **Denial of service.** A seed can refuse to answer; the joiner tries every seed and retries. Replies are bounded
  (16 MiB) and each seed attempt has a 10 s budget. On the seed, bootstrap requests share the mesh acceptor's limit
  of pending handshakes and are served only to members.
