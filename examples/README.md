# Example configuration

Commented configuration files for one example network, `ExampleNet`: two hubs, two leaves, a P10 gateway linking
GNUWorld, and a service member. Every key the loaders accept appears, set or commented out at its default, with its
units, range and IRCu counterpart. Values in angle brackets (`"<...>"`) are placeholders to replace.

| File | Read by | What it is |
| --- | --- | --- |
| [`network.toml`](network.toml) | `ircd network sign` | The network config: members, links, operator classes, the P10 border, registration checks, S-lines, service grants and the settings every server must share. **The one file that is signed.** |
| [`node-hub.toml`](node-hub.toml) | `ircd` | A hub's `node.toml`: identity, listeners, certificates, client policy, operators and the servers it dials. Shows every key. |
| [`node-leaf.toml`](node-leaf.toml) | `ircd` | A leaf's `node.toml`, showing only what differs from a hub, and the seed bootstrap of a joining server. |
| [`gateway.toml`](gateway.toml) | `ircu3-gateway` | The gateway member's config: `node.toml`'s format without the client-facing keys, plus the P10 links. |
| [`service.toml`](service.toml) | a service built on `ircu3-service` | A service member's identity, certificate and hubs. |
| [`admin.toml`](admin.toml) | `ircu3-admin` | The optional network admin web UI: its listener, the hub it talks to, its users. |

## How they fit together

- **`network.toml` is the same for the whole network.** The admin signs it and posts the signed result to any
  server; once a majority of the votes accepts it, every server runs it. Membership, links and everything that must
  agree on every server live there: no server can change them alone.
- **The other files are per server and never signed.** Each names its own member (`server_name`, `server_id`), its
  certificate (which one of that member's pins in `network.toml` matches: `cert_sha256`, the certificate's SHA-256,
  or `key_sha256`, its public key's; `ircd pin <cert.pem>` prints both) and the admin's public key
  (`network_admin_key`), which every server pins. A server may start from a copy of `network.toml`
  (`network_config`), or fetch the signed config from a running member (`[[seed]]`, see `node-leaf.toml`).
- The `role` of a member in `network.toml` decides which program runs it: `hub` and `leaf` run `ircd` with a
  `node.toml`, `gateway` runs `ircu3-gateway` with a `gateway.toml`, `service` runs on `ircu3-service` with a
  `service.toml`. Each program refuses a member of another role.

## Signing and proposing a network config

```sh
ircd network keygen --out admin.key            # once: the admin key pair; put the public key in every server's
                                               # network_admin_key
ircd network sign --key admin.key --out v1.json network.toml
curl -H 'content-type: application/json' --data-binary @v1.json http://127.0.0.1:8080/network-config
```

To change the network, edit `network.toml`, sign it again and post the result the same way. Versions, `--current`,
majorities and joining servers are described in
[Network config and membership changes](../docs/operating.md#network-config-and-membership-changes-networktoml) of
`docs/operating.md`; the per-server files in
[Configuring a server](../docs/operating.md#configuring-a-server-nodetoml) and
[the P10 gateway](../docs/gateway.md).

The tests in `crates/host/tests/examples.rs` load every file here through the real loaders and fail when a config
key is added without being documented here.
