# Differences from ircu2

ircu3 follows ircu2 (Undernet's IRCu) wherever IRCu defines an answer: commands, numerics, modes, split and netjoin
outcomes, flood protection and the operator model. [CODEMAP.md](CODEMAP.md) names the ircu2 source each command
follows, and `just ircu2-diff` replays a scripted session against a real ircu2 and prints the differences
([testing.md](testing.md)).

This page lists what differs on purpose. There are three kinds:

- **Consequences of the mesh**: things that cannot be the same because servers are not in a tree.
- **Deliberate deviations**: places where ircu3 behaves differently by default.
- **Opt-in extras**: features IRCu does not have. They are off by default and switched on by the network or the
  server, so a network that does nothing gets IRCu's behaviour.

## Consequences of the mesh

- **Netsplits and netjoins.** A split server's users disappear with IRCu's `*.net *.split` QUITs, and the merge
  follows IRCu's rules: the older channel wins, the newer side loses its modes, key, limit, bans and topic and its
  members' ops and voices, Net Riders are kicked, and a nick collision kills the loser as IRCu does. Two servers that
  accept the same nick at once, before either hears of the other, collide the same way. One refinement: for channels
  of equal timestamp the merge is three-way against the state before the split, so one-sided removals (`-i`, an
  unban, `-k`) survive and members who were opped in the older instance keep their op.
  Where ircu3 meets a real ircu2 server (the P10 gateway), the strict IRCu outcome is used.
- **Changes in order, except when reordered.** Clients see each change as its own line, in the order the network
  applies them, as IRCu relays them, also when several arrive together. A server that learns of a change ordered
  before changes it already showed (two servers changed the same channel at the same moment) shows the net result,
  as it does for a netjoin. The P10 gateway relays changes to an ircu2 server the same way, one by one with messages
  in their place among them, and sends the net change where clients see one (see "Outbound order and coalescing" in
  [the gateway guide](gateway.md)).
- **A lagging server is not split at once.** For the first seconds of silence the server's users stay on the network
  and clients see no `QUIT`; the full netsplit follows after twice the ping frequency (see
  [Netsplits](operating.md#netsplits)).
- **`SQUIT` and `CONNECT`** drop and dial a configured mesh link. `SQUIT` holds the link down for a while and never
  removes a member; membership changes only by a signed network config.
- **`LINKS`, `MAP`, `TRACE`, `STATS l`** show this server's view of the mesh. There is no uplink, so per-link counters
  that depend on a tree are not derived.
- **`STATS v`/`V`** keep IRCu's formats, filled from the mesh: a member's uplink and hops are those LINKS shows, its
  numeric is its P10 numeric (`*` without a P10 border) and mesh id, its lag the seconds since its latest beacon; RTT,
  Up and Down are 0 (no round trip is measured) and `A` is never set. The field mapping is in
  [STATS](operating.md#stats).
- **Network config queries.** `STATS N`/`netconfig`, `M`/`members`, `operclasses`, `settings`, `limits`, `p10`,
  `services`, `quorum` and `netchain` show the signed network config, which IRCu does not have; `N` and `M` are letters
  ircu2's `s_stats.c` does not use, and IRCu's letters keep their meaning. They are operator-only and read-only, like
  `STATS mesh`, so they are not behind a switch: a user sees `481`, as for IRCu's hidden queries, and nothing else
  changes.
- **Secret channels are stricter.** Non-members cannot see a `+s` channel in any query.
- **One MOTD.** A remote `MOTD` answers with the MOTD of the server asked, not a separate `remote.motd`.
- **Server notices** name the real server; `Net junction` and `Net break` appear when a server becomes visible or stops
  being visible.
- **No `SETTIME`.** Time is not negotiated between servers (`SETTIME`, `RPING`, `UPING`, `ASLL`, `DESYNCH`, `PROTO`
  and `HASH` answer `421`). `POST` closes the connection, as in IRCu.
- **Server-to-server commands from clients.** The P10 server commands (`BURST`, `END_OF_BURST`, `ACCOUNT`, `XQUERY`
  and so on) are not client commands. ircu3 speaks P10 only through the gateway
  ([operating.md](operating.md#p10-gateway-ircu3-gateway)).

## Deliberate deviations

### Channels

- **Replies for a secret or private channel a client is not on.** `NAMES` ends with `366` (`End of /NAMES list.`),
  where ircu2 sends nothing at all (`ircd/m_names.c`), and `TOPIC` answers `403` (`No such channel`) as RFC 2811
  asks, where ircu2 answers `442` (`ircd/m_topic.c`). Neither reply shows anything about the channel.
- **No `&` channels.** Server-local channels do not exist and there is no switch for them. ircu3 behaves like ircu2
  with `LOCAL_CHANNELS` off: `005` has `CHANTYPES=#`, `JOIN &x` is `403`, and every other command treats an `&` name as
  a channel that does not exist. The `HIS_WHOIS_LOCALCHAN` feature does not exist either.
- **A mesh ceiling on ban lists.** A local user's `MODE +b` is limited as in IRCu (100 entries or 4000 bytes of masks,
  `478`), but where IRCu lets servers, `OPMODE` and `BURST` grow a list without bound, replicated state caps every
  channel ban and exception list at 1024 entries.
- **Ban list order within one change.** As in IRCu, the ban list (`367`) shows the bans set by `MODE` newest first,
  then those learned from a P10 net burst, the earliest burst first. The replicated list keeps when each ban was set
  but not the order of the masks within one change: the bans of one `MODE` line, which IRCu lists last mask first,
  and those of one burst, which IRCu lists in the burst's order, are listed in the order of their casefolded masks.
- **`+z`** is IRCu's derived marker on a `+Z` channel that has a member not connected over TLS; it is never set or
  stored. ircu2 derives it from secure groups, which ircu3 does not have. `+Z` refuses a non-TLS join with `469`.

### Bans and jupes are network-wide

Bans are always global. There are no local G-lines (`GLINE` naming a server, or without a target), no local activation
state of a global G-line, no local jupes, no `[[kill]]` blocks (`STATS k` answers `219` alone), and the privileges
`LOCAL_GLINE`, `LOCAL_JUPE` and `LOCAL_BADCHAN` do not exist. Server jupes are replicated, nick jupes are part of the
signed network config. Per-server configuration is limited to admission (`[[client]]` blocks) and capacity.

### Operators

- **Every operator is global (`+o`).** There is no `+O` and no local operator, so there are no `LOCAL_*` privileges and
  no `(o)` notices. `004` does not list `O`.
- **Classes in the signed config.** What an operator may do, and where, is its *class*
  (`[oper_class.<name>]`: a privilege list and a scope of `network` or a list of members), resolved live, so editing a
  class changes every operator of it without a new `OPER`. Grants come from services (the account backend's login names
  a class) or from `OPER` against `[[oper]]` entries in `node.toml`. Scope bounds where a command takes effect: the
  `KILL` victim's server, the whole network for G-lines, jupes and channels.
- **`OPER` passwords** are argon2id hashes, an entry may require a client certificate fingerprint as a second factor,
  and a successful `OPER` is followed by a server `NOTICE` naming the class after `381`. The `is now operator` notice has
  no `(O)` suffix.
- **Extra privileges.** `CLOSE`, `SQUIT` and `CONNECT` are privileges here (IRCu has none) so that an operator without
  them cannot partition the mesh. `PRIVS` lists the set, without `PROPAGATE` and the `LOCAL_*` and `*_LCHAN` entries.
- **`OPMODE` is off by default** and is an opt-in network feature (below); `CLEARMODE` is not gated.
- **Net Rider exemptions** use the replicated operator state: `+i` kicks all but operators, `+r` those without an
  account, `+Z` those not on TLS.
- **Hydra and resume** keep an operator's `+o` across a move; a certificate-restricted grant is dropped if the new
  connection does not present the certificate.

### Flood control

IRCu's flood protection is the default (connection classes with SendQ, `maxflood` and ping frequency, per-command
input lag including operators, target-change and nick-change throttling, IPcheck). Deviations:

- **Throttle instead of kill.** A client over its class `maxflood` is not read until its queue drains to half;
  `Excess Flood` (IRCu's reason) follows only after `throttle_max_secs` (300) of continuous throttle, past the hard cap,
  or past `max_throttled_per_ip` (2; an IPv6 `/64` counts as one address) and `max_throttled_percent` (5 % of the
  client capacity). `[flood] overflow = "kill"` restores IRCu's immediate kill. A throttled connection is not
  ping-timed out.
- **Class defaults.** The built-in `default` class pings every 90 s (IRCu's `PINGFREQUENCY` is 120) and has no link
  limit (IRCu's built-in class has `MaxLinks` 1). A class's `maxlinks` counts this server's admitted clients of the class.
- **Several state changes in one line** (`JOIN #a,#b,…`, `JOIN 0`) add half a second of input lag for each change after
  the first.
- **Operators are charged input lag**, as in IRCu; `[flood] oper_lag_exempt = true` exempts them.
- **Hydra primaries.** A primary closed `Excess Flood` quits without a handoff; a promoted primary starts in debt; a
  SendQ overflow hands off at most once per `sendq_handoff_window_secs` (600).
- The SendQ quit text is IRCu's `Max sendQ exceeded`. The limit of 3 failed SASL attempts per connection is not IRCu's.

### Accounts and SASL

- An account is set once and never renamed or cleared. Afterwards only its id and flags change, as ircu2's `AC` allows.
  Account names are at most `ACCOUNTLEN` (12) characters.
- `AUTHENTICATE` from a user who already has an account answers `907`, whatever gave the account.
- A SASL backend answer with an account longer than 12 characters fails the login (`904`); ircu2's own SASL path would
  cut it to 12, which could give two logins one name.
- The `sasl` capability is offered only when a backend exists (a policy service, a service member or the P10
  services), as ircu2 offers it only while its SASL server is linked.

### Clients, lookups and secure connections

- **`[[client]]` blocks** (IRCu's `Client` blocks) take `password_hash` (argon2id) instead of a plain `password`, and a
  `class` that names a `[[class]]`. A refused connection gets IRCu's `465`.
- **DNS and ident** follow `s_auth.c` (forward-confirmed DNS, RFC 1413 ident, the same texts, a 9 s timeout), with one
  stricter rule: an empty hostname, or one starting with `:`, is refused. Both lookups can be switched off.
- **WHOIS `671`** is always `is using a secure connection`. ircu2 appends ` (secure network path)` when no link on the
  path is plaintext; every mesh link is mutual TLS, so the suffix would carry no information.
- **`KILL`** does not chase a recent nick change through WHOWAS.
- **`REHASH`** does not reload TLS material, and `RESTART` relies on the supervisor; use `ircd upgrade` to change the
  binary ([Hot reload](operating.md#hot-reload)).
- **CPRIVMSG/CNOTICE** need voice or op, and are echoed to an `echo-message` sender.
- **`WHOWAS`** is a node-local ring of 800 entries.
- **`WHO` hop count** (with `HIS_WHO_HOPCOUNT` off, or to an operator) is 0 for the server's own users and 1 for
  every other user, every member being one mesh hop away; an ircu2 server shows the mesh's users at their P10
  distance.
- **`WHO` order.** The network state does not keep the order in which users joined. Replies list users and channels
  in the mesh's own order, and a user listed by nick or by mask who is in several public channels shows the first by
  name. ircu2 lists newest members first and shows the channel the user joined last.
- Not supported: `ANNOUNCE_INVITES`, `PROVIDER`, `MOTD_BANNER`, `NODEFAULTMOTD`, `TRUST_USERNAME`, `STRICT_USERNAME`,
  `HACK(4)` notices for `OPMODE`/`CLEARMODE`, and the `OPLEVELS` feature (off).

### Server notices

IRCu's notice masks and texts are used wherever IRCu has one. Differences:

- `*** Notice -- <server> hot reloaded (<build>, frozen <n> ms)` under `SNO_NETWORK`, on every server after a hot reload.
  On by default; `reload_notices = false` hides it per server.
- `*** Notice -- Network rules version <n> activated` under `SNO_NETWORK` when a rollout activates a rules version.
- `*** Notice -- Network config version <n> applied (head <id>, proposed at <member>): <n> changes` under
  `SNO_NETWORK` when the signed network config a server runs changes, each server to its own operators; a dangerous
  change (`, DANGER: …`) also under `SNO_OLDSNO`, and so is a config the server refuses or halts on
  ([Network config notices](operating.md#network-config-and-membership-changes-networktoml)). IRCu has no signed
  config to tell of.
- `connexit_notices` (IRCu's `CONNEXIT_NOTICES`) is off by default; with it on, the `Client connecting` text has no
  connection class and no P10 numeric.
- Three operator-only snomask bits are added and belong to no default mask: `SNO_NICKCHG` (nick changes of every
  visible user), `SNO_REMOTECONNEXIT` (clients connecting and exiting on other servers) and `SNO_MESH` (details of the
  mesh links' stages, restarted servers and network config versions).
- Mesh links have their own notices instead of IRCu's server link lines: `Link with <server> established.` on
  `SNO_OLDSNO` (IRCu's `server_estab` text), and on `SNO_NETWORK` a refused handshake, a link closed with its reason,
  `Synced from <server>: <n> events in <t> s.` (where IRCu says `Completed net.burst from <server>.`), this server
  becoming ready or no longer ready, and `Partition: …` and `Merge: …`
  ([Server notices of mesh links](operating.md#server-notices-of-mesh-links)).

## Opt-in extras

Everything below is off unless stated. A network-wide switch lives in the signed `network.toml` and applies to every
server; a per-server switch lives in `node.toml`.

| Feature | Switch | Default | What it adds |
| --- | --- | --- | --- |
| Channel ban exceptions | `network.toml` `[features] ban_exceptions` | off | Mode `+e`, `EXCEPTS=e` in `005`; while off `+e` is `472` |
| IRCv3 `setname` | `[features] setname` | off | The `setname` capability, `SETNAME`, `NAMELEN` in `005` |
| IRCv3 bot mode | `[features] bot_mode` | off | User mode `+B`, `BOT=B` in `005`, `335` in WHOIS, the `bot` tag |
| IRCv3 `MONITOR` | `[features] monitor` | off | `MONITOR`, `MONITOR=<n>` in `005`, `730`-`734` |
| IRCv3 `standard-replies` | `[features] standard_replies` | off | The capability is offered (`FAIL` is sent regardless) |
| IRCv3 `sts` | `[features] sts`, plus `[sts]` in a server's `node.toml` | off | The `sts` capability on servers that have a policy |
| `OPMODE` | `[features] opmode` | off | The operator command; off answers `421` (IRCu has it) |
| Hydra | the client requests `undernet.org/hydra` over TLS | per client | Redundant connections and failover ([hydra.md](design/hydra.md)) |
| Resume | `node.toml` `[resume] enabled` | off | `undernet.org/resume`, `BRB` ([resume.md](design/resume.md)) |
| Throttle `overflow = "kill"` | `node.toml` `[flood]` | throttle | Returns to IRCu's kill (see Flood control above) |
| Connect/exit notices | `node.toml` `connexit_notices` | off | IRCu's `SNO_CONNEXIT` notices |
| P10 gateway | `p10` table in `network.toml`, `ircu3-gateway` | off | Link to ircu2 or GNUWorld ([p10-border.md](design/p10-border.md)) |
| Service members | `[[service]]` in `network.toml` | none | Services as zero-vote mesh members ([service-members.md](design/service-members.md)) |
| Policy service | `node.toml` `[policy]` | none | SASL backend over HTTPS ([policy-api.md](design/policy-api.md)) |
| Registration checks | `network.toml` `[[registration.check]]` | none | Pre-registration checks against a services server |
| Seed bootstrap | `node.toml` `[[seed]]` | none | Join without a copied `network.toml` ([seed-bootstrap.md](design/seed-bootstrap.md)) |
| WebSocket | `websocket = true` on a client listener | off | RFC 6455 clients (ircu2 has them too) |

Capabilities IRCu does not offer but ircu3 keeps **on by default** are `multi-prefix`, `batch` and `labeled-response`
(ported from ircu2's `feat/labeled-response` branch). Every capability can be switched off per server in `[caps]`,
which also carries IRCu's own `FEAT_CAP_*` toggles.

The extras that are replicated state (`setname`, bot mode, ban exceptions, `opmode`) are network-wide because a client
that roams between servers must meet the same set. Switch one on only after every server runs a build that knows it: a
config with an unknown feature on cannot be read.
