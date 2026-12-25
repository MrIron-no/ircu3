# ircu3-service

The library a service written in Rust (a channel service, an operator service, a drone scanner, …) links to run as an
ircu3 **service member**: a zero-vote, full replica of the mesh whose authority is its grant in the signed network
config, and which owns its pseudo-users as a server owns its clients. One process is one member and may host several
modules; its grant is the union of what they need. Design: `docs/design/service-members.md`; configuring the member
and its grant: `docs/operating.md`, "Service members".

What you get:

- the **final** network state (never rewound), and an event each time more history becomes final;
- messages to your pseudo-users (private, `nick@server`, channel, `WALLOPS`), and messages to `name@<your server>`
  for names that are no pseudo-user (stealth modules);
- registration checks naming your server and SASL exchanges sent to you;
- calls to author any event a service may author, as a pseudo-user or as your server, each checked against your grant
  before it leaves (and again by every node when it applies);
- a freeze and restore of the whole member for hot upgrades of your process.

## Types

| Type | What |
|---|---|
| `ServiceCore` | The sans-IO member: the irc layer's `Server` (and the mesh `Node`) of your server. No clock, socket or randomness inside: every call takes the time. |
| `Event` | What your service hears (below). |
| `Action` | What the transport does: `Send`, `Close`, `SetTimer`, `Dial`, `NetworkChanged`, and `Event(Event)`. The runner carries them out; a custom host may too. |
| `SubmitError` | Why a call was refused at once: `NotReady`, `Scope(scope)` (checked from the grant), `Refused(reason)` (the node's reason, e.g. `service: nick not granted`, `service: missing scope gline`). |
| `PseudoUser` | A pseudo-user to introduce: nick, ident, host, realname, user modes (`chserv` is `+k`; `pseudo_oper` is `+o`, shown as an operator with no privilege, when your grant's `umodes` lists `o`), `+i`, and `tls` (`+z`): **on by default** (`PseudoUser::new`), as its only connection is your mesh link, which is mutual TLS; set `tls: false` to introduce it without `+z`. No grant letter is needed either way; `umodes.tls` is not used. |
| `Frozen`, `RestoreError` | A frozen member for a hot upgrade. |
| `Runner`, `RunnerHandle` | The tokio runner: links, timers, redials; `RunnerHandle::call` runs a closure on the core from another task, `stop` ends the runner and returns the core. |
| `Connector`, `tls::TlsConnector` | How links open; production: TCP and TLS 1.3 against the network config's certificate pins, as the ircd's mesh. |
| `ServiceConfig` | `service.toml` (below): `load` (no network access), `load_or_bootstrap` (async: fetches the network config from a seed when there is no cache yet), `seed_plan`, `network_cache`. |
| `NetworkCache`, `bootstrap::*` | Joining from a seed: `bootstrap::run(plan)` (fetch and verify until a seed answers, then write the cache), `bootstrap::attempt(plan)` (one round, nothing written); `NetworkCache` keeps the cache current, given to `Runner::keep_network_cache`. |
| `ServerHost` | An ordinary member's `Server` under the same runner, for tests and tools. |
| `types::*` | Re-exports: `State`, `User`, `Channel`, `SessionId`, `Stamp`, `InjectOp`, `ServiceAct`, `MsgTarget`, `MsgKind`, `Message`, `AuthRequest`, `SaslVerdict`, `Scope`, `ServiceGrant`, `ModeChange`, `UserModeChange`, `Time`, … |

### Events

| Event | When |
|---|---|
| `Ready` | The member can act: its node is ready, the applied config makes it a service member, and no pseudo-user of an earlier incarnation is left. Again after it recovered (a heal, a restore). |
| `Final { events, frontier }` | The watermark advanced: `events` (in order) are now final, folded into `final_state()` at `frontier`. Final history is never rewound. |
| `FinalReset { frontier }` | The final state was replaced as a whole (a join from a snapshot, an adoption, a rebuild): resync from `final_state()`. |
| `StateChanged { inserted, full }` | Opt-in (`set_live_events`): the live state changed. Live history can be rewound. |
| `Message { message, recipients }` | A message reached your pseudo-users `recipients`. |
| `Directed { from, id, sender, nick, user, host, account, tls, name, kind, text, tags }` | A `PRIVMSG`/`NOTICE` to `name@<your server>` where `name` is no pseudo-user. Answer with `reply_directed(known)`: unknown gives the sender `401`, no answer in 10 s `402`. |
| `Check { from, key, query }`, `CheckDone` | A registration check naming your server; the asking server stopped waiting. |
| `Sasl { from, id, request }`, `SaslAbort` | A SASL exchange sent to you; the client aborted it. |
| `Spam { from, key, sender, target, captures }`, `SpamDone` | As the spam filter (`sline`): a message an S-line matched is held on server `from`; answer with `reply_spam(allow)` within the `[sline]` hold timeout. The asking server stopped waiting. |
| `XQuery { from, routing, query }` | Another service member (`from`, its name) sent you an `XQUERY`: answer with `xreply` lines. |
| `XReply { request, from, routing, text }` | A reply line to your `xquery` `request` from the server `from` it asked, with your routing. As many as the server sends; none is final. |
| `XQueryFailed { request, server, routing, reason }` | Your `xquery` could not be delivered after it was sent (`Server not online`): no reply comes. |
| `AccountLookup { request, name, result }` | The answer to your `account_lookup`: `Found { name, id }` (the account's canonical name and id), `NotFound`, or `Unavailable(reason)`. |
| `Accepted`, `Confirmed`, `Refused { request }` | What became of a submission (refusals after the call; refusals at once are the call's error). |
| `Warning { text }` | Something to log. |

### Calls on `ServiceCore`

| Call | Scope | What |
|---|---|---|
| `final_state()`, `final_frontier()` | – | The final state and its position. |
| `state()`, `grant()`, `pseudo_users()`, `find_user(nick)`, `linked_peers()`, `is_ready()` | – | Live reads. |
| `introduce(now, PseudoUser) -> SessionId` | `pseudo` | A new pseudo-user (nick within `nicks`, modes within `umodes`, at most `max_pseudo_users`). It is `+z` unless `tls` is `false`: clients see it as any TLS user (`WHOIS` `671`, `WHO` `z`, admitted to `+Z` channels), and over P10 its `N` line carries `+z`. With `umodes.pseudo_oper` (grant letter `o`) every server shows it as an operator (`WHOIS` `313`, `WHO` `*`, `LUSERS`, `+o` over P10), one event per pseudo-user, so a burst of clones needs nothing more; it gets no operator class and no privilege (refused without `o`: `service: user mode not granted`). A channel it creates by joining gives it ops, as a services `CREATE` over P10; with `channel.join` its `Join` skips bans, `+i`, `+k`, `+l`, `+r` and `+Z`. |
| `quit(now, session, reason)` | – | One of yours quits. |
| `submit(now, InjectOp) -> RequestId` | per op | Any event as a pseudo-user: `NickChange`, `Join`, `Part`, `Mode` (forced with `channel.mode`; `+R` also `channel.register`), `OperMode` (`channel.opmode`), `ClearMode` (`channel.clearmode`), `Kick` (`channel.kick`), `Topic` (`channel.topic`), `Invite`, `Away`, `Account` (`account.set`, any user), `UserMode` (`user.mode` for users you do not own; never `+o`), `Kill` (`user.kill`), `Gline` (`gline`, within `gline_max_ms`), `Jupe` (`jupe`), `Silence`, `Realname`. |
| `server_act(now, ServiceAct)` | per act | An act of your server, no pseudo-user (clients see a server name as the source): `Mode` (`channel.mode`), `OpMode` (`channel.opmode`), `ClearMode` (`channel.clearmode`), `+R` also `channel.register`; `Kill { target, reason }` (`user.kill`); `Gline { mask, reason, expire_ms, lifetime_ms, active }` (`gline`; `active: None` modifies, `Some(false)` deactivates); `Jupe { server, reason, expire_ms, active }` (`jupe`); `Kick { channel, target, reason }` (`channel.kick`); `Topic { channel, text }` (`channel.topic`); `Invite { channel, target }` (`channel.invite`); `Sline { pattern, active, expire, types }` (`sline`); `UserOpMode { target, mode, class }` (`user.opmode`, below). |
| `pseudo_act(now, by, ServiceAct)` | per act, as `server_act` | The same act with your live pseudo-user `by` as its source, as GNUWorld's acts are: clients see it from `Nick!user@host` (`KILL`, `MODE`, `KICK`, `TOPIC`, `INVITE`; a kill's quit is `Killed (Nick (<reason>))`), a G-line's or jupe's setter is its nick, the P10 side sees its numnick. The authority is the scope alone: the pseudo-user needs no `+o`, and its `+o` gives none. `UserOpMode` and `Sline` stay your server's. Refused when `by` is not one of your live pseudo-users (`service: not an own pseudo-user`). |
| `burst_join(now, by, channel, ts, modes, op, voice)` | `channel.burst` (an older `ts` also `channel.burst.ts`; `+R` in `modes` also `channel.register`) | GNUWorld's `xServer::JoinChannel` (`ServiceAct::BurstJoin`): your pseudo-user `by` joins `channel` as one member of an ircu2 `BURST`, opped or voiced as asked, with `modes` (`ChannelModes`) added. A missing channel is created at `ts` (`None`: now) with exactly `modes`; an existing one keeps its TS (`None` or a newer `ts` is the channel's), so this joins an existing channel opped; an older `ts` wipes the channel's modes, bans, topic and every member's op and voice first and takes that TS. Clients see the `JOIN` and a server `MODE`; over P10 it is part of your server's burst while that is on its way, else your pseudo-user's `J` and a `MODE` from your server. Refused without `by` (`service: a burst join needs a pseudo-user (by)`). |
| `set_account(now, target, account, id, flags)` | `account.set` | The account of any user, from your server. |
| `set_user_modes(now, target, changes)` | `user.mode` | User modes of any user, from your server (never `+o`). |
| `set_user_opmode(now, target, mode, class)` | `user.opmode` | ircu2's user `OPMODE` from your server (`ServiceAct::UserOpMode`): `UserOpMode::Oper` makes a mesh user who is no operator an operator of `class`, network-wide: one of your grant's `oper_classes`, `None` for the first (the default). A later `Oper` with another class re-classes a grant your server gave (e.g. a user's level changed); an operator whose grant came from `OPER`, a services login or another service keeps it. `Deoper` removes any operator grant; `HideHost` sets `+x` on a user with an account; both take `None`. The grant stays at logout and account changes: send `Deoper` to end it (it also ends at `QUIT`, `KILL` and the user's own `MODE -o`). Refused: a P10 user (`service: not a mesh user`), your own pseudo-users (`service: own pseudo-user`), a class your grant does not list, and every `Oper` when the list is empty (allowed from rules 2) (`service: operator class not granted`), a class with `Deoper` or `HideHost` (`service: malformed act`). |
| `send(now, from, target, kind, text)` | `wallops` for `WALLOPS`, `broadcast` for a notice to every user | A message from a pseudo-user. |
| `send_as_server(now, target, kind, text)` | `server.notice` (to a user or a channel), `wallops`, `broadcast` | A message from your server name (`:x.undernet.org NOTICE nick :…`). |
| `reply_check(now, to, key, text)` | `query.answer` | `OK [text]`, `NO <reason>`, `MORE <text>`, `AGAIN <text>`. |
| `reply_sasl(now, to, id, SaslVerdict)` | `sasl.answer` | `Success { account, account_id }` or `Failure`, within 10 s. |
| `reply_directed(now, to, id, known)` | – | Whether the `name` of a `Directed` event exists. |
| `reply_spam(now, to, key, allow)` | `sline` | The verdict on a held message: `allow` delivers it, else it is blocked (`401`/`404` to the sender). |
| `xquery(now, target, routing, query) -> RequestId` | `query.xquery` | ircu2's `XQUERY` (`m_xquery.c`): `query` to the server `target`, a P10 server (e.g. GNUWorld's `ISUSER +<account>` to mod.cservice; the P10 border relays it as `XQ` and the server's `XR` lines back) or another service member (over the mesh, not replicated). `routing` is one word of yours, unique among your open queries to `target`, given back with every `XReply`. Refused at once for a server that is unknown or not linked (`Server not online`), a routing in use, or a malformed routing (1-64 bytes, no space) or query (1-450 bytes). The query stays open until `xquery_done` or 10 minutes without a reply line. |
| `xquery_done(now, request)` | – | Stop waiting for `request`'s replies; later lines are dropped. |
| `xreply(now, to, routing, text)` | – | One reply line to an `XQuery` from the service member `to`, with its routing. Answering needs no scope, as in ircu2. |
| `account_lookup(now, name) -> RequestId` | `account.lookup` | The account `name` in the network's policy backend (cservice-api's `GET /irc/v1/account/{name}`), e.g. an offline account's id. A service member has no backend of its own: the lookup goes to the linked members with `[policy]` (one at a time; one without answers at once and the next is asked). With none reachable the answer is `Unavailable` at once. |
| `set_live_events(on)` | – | Opt in to `StateChanged`. |
| `set_version(version)`, `version()` | – | The version string your member reports: its IRC `351` and what every server (`/summary`, `ircu3-admin`) shows for it. The ircu3 library's (`ircu3_service::VERSION`, its release tag or git revision) unless you set your program's, e.g. `concat!("rustworld-", env!("CARGO_PKG_VERSION"))`; set it again after `restore`. 1 to 64 bytes of printable ASCII without spaces, else refused. |
| `freeze(now)`, `ServiceCore::restore(frozen, node, now)`, `Frozen::resume_clock()` | – | Hot upgrade (below). |

A submission the node accepts becomes an event at once (`Event::Accepted`) and applies on every node. Apply checks the
grant again at the event's position in the log: an event ordered before yours (a config that narrowed your grant,
another server's change) can still make it change nothing, as on any IRC network. Read the final state for the
outcome.

The outcome events of a submission (`submit`, `quit`, `server_act`, `pseudo_act`, `burst_join`, `set_account`, `set_user_modes`,
`set_user_opmode`; `introduce` returns the session and uses `submit` underneath, so call `new_session` and `submit(InjectOp::Introduce { .. })` when
you need its `RequestId`):

- an `Err` from the call: refused at once, nothing was sent;
- `Accepted { request }`: the event exists. It is emitted inside the submitting call, before the call returns the
  `RequestId`, so do not wait for it;
- `Confirmed { request }`: the event reached another node, exactly once per submission. A peer's acknowledgement
  usually brings it within one round trip. After a restart while the network had split this member off, the member
  rejoins on its own side, and its events reach the network only when a hub's `Merge` heals the split (a few seconds);
  the `Merge` confirms them;
- `Unconfirmed { request }`: no peer acknowledged it within the ack timeout (2 s by default). Not final: `Confirmed`
  still follows once the event reaches another node (no hub link, or a split not healed yet);
- `Refused { request, reason }`: refused after it was taken.

These arrive with live events on or off (`set_live_events`).

## Lifecycle

1. **Configure** the member in the signed `network.toml` (`role = "service"`, links to hubs, a `[[service]]` grant)
   and sign it (`ircd network sign`). Give the service a certificate whose SAN is its member name.
2. **Start**: `ServiceConfig::load_or_bootstrap("service.toml").await` (or `ServiceConfig::load` for a
   `service.toml` with `network_config`), `TlsConnector::load(&cfg.node.network, &cfg.cert, &cfg.key)`,
   `ServiceCore::with_peers(cfg.node, cfg.peers, Incarnation(now.wall_ms), now)`, then
   `Runner::with_clock(core, Arc::new(connector), clock).run(on_event)`, after `runner.keep_network_cache(cache)` when
   `cfg.network_cache()` gives one (below). The runner dials the hubs; the node joins and catches up.
3. **`Event::Ready`**: introduce your pseudo-users. A restart is a new incarnation: the network quits the old
   incarnation's pseudo-users (`ServerRestarted`), and `Ready` waits until that has applied, so their nicks are free
   again (an introduction reusing a nick still taken would be a nick collision, which kills the newer of two users as
   IRCu does). Introduce them again on every `Ready` (check `pseudo_users()` first: after a heal or a restore they
   are still there).
4. **Run**: follow `Final`/`FinalReset` and read `final_state()`; answer `Message`, `Directed`, `Check`, `Sasl`; act
   with the calls above.
5. **Splits**: you stay with your hubs' side. The other side's clients see your pseudo-users quit (a services split)
   and come back at the heal. Your replicated acts (accounts, G-lines, modes) stay in force on both sides.
6. **Hot upgrade**: `RunnerHandle::stop`, then `core.freeze(clock.now())?.to_bytes()?` with your modules' own state,
   and hand both to the new process. There: `let frozen = Frozen::from_bytes(&bytes)?; let clock =
   frozen.resume_clock();`, `ServiceCore::restore(frozen, node, clock.now())?`, and run it with
   `Runner::with_clock(core, connector, clock)`. The resumed clock's monotonic time goes on from the old process's
   (advanced by the wall time the handover took), and the restored core requests every timer that was pending at the
   freeze again with its old deadline, so the runner needs nothing else; one that fell due during the handover
   fires at once. The member keeps its incarnation, so its pseudo-users stay. Link sockets are not handed over yet: the restored member dials its hubs
   again, and must do so within the peers' reachability timeout (2 s by default) or the network sees a split.
7. **Stop**: `RunnerHandle::stop`. The hubs see your link drop; the network removes your pseudo-users.

## `service.toml`

```toml
server_name = "x.undernet.org"     # its member name (role "service")
server_id = 900
network_config = "network.toml"    # the network config it was configured in (relative to this file)
cert = "certs/x.crt"
key = "certs/x.key"
network_admin_key = "<64 hex digits>"   # the admin key the first signed config carries

[[peer]]                           # a hub's mesh address, when the network config gives it none
name = "hub1.undernet.org"
address = "hub1.undernet.org:7000"
```

### Joining from a seed

Like an ircd (`node.toml`), a service can start without a copy of `network.toml`: leave `network_config` out, give
`network_admin_key`, and name one or more running members as seeds.

```toml
server_name = "x.undernet.org"
server_id = 900
cert = "certs/x.crt"
key = "certs/x.key"
network_admin_key = "<64 hex digits>"       # required in this form
# network_cache = "network-cache.json"      # default: next to service.toml

[[seed]]
address = "hub1.undernet.org:7000"
# name = "hub1.undernet.org"                # optional: the member the seed must authenticate as
```

`ServiceConfig::load_or_bootstrap` fetches the signed network config chain from the seeds when there is no cache yet
and adopts it only if it is signed under `network_admin_key`, lists this member as role `service` with `server_id`
and the certificate in `cert`, and the seed's certificate is a member's pin. It writes the verified chain to
`network_cache` (atomically, mode 0600) and loads from it. Until a seed answers with such a config it retries, 1 s
doubling to 30 s, logging each seed's reason; wrap the call in a timeout to give up earlier. Later starts load the
cache and contact no seed, so a restart works while the seeds are down. Each verified seed becomes a dial address
(`cfg.peers`) for the member it authenticated as, unless a `[[peer]]` names that member.

The cache must follow the network, so that a restart pins the members of the config the service runs then: give the
runner the keeper from `cfg.network_cache()`. It rewrites the file whenever the service runs a newer config that
still lists it (checked when the membership changes and every 5 s), as the ircd does.

```rust
use std::sync::Arc;

use ircu3_service::runner::Clock;
use ircu3_service::tls::TlsConnector;
use ircu3_service::types::Incarnation;
use ircu3_service::{Runner, ServiceConfig, ServiceCore};

async fn start(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    // Fetches and verifies the network config from a seed the first time; later starts read the cache.
    let cfg = ServiceConfig::load_or_bootstrap(path).await?;
    let connector = TlsConnector::load(&cfg.node.network, &cfg.cert, &cfg.key)?;
    let cache = cfg.network_cache();
    let clock = Clock::new();
    let now = clock.now();
    let core = ServiceCore::with_peers(cfg.node, cfg.peers, Incarnation(now.wall_ms), now);
    let mut runner = Runner::with_clock(core, Arc::new(connector), clock);
    if let Some(cache) = cache {
        runner.keep_network_cache(cache);
    }
    runner.run(|_core, _now, _event| { /* your service */ }).await;
    Ok(())
}
```

A host other than `Runner` keeps the cache itself: call `NetworkCache::keep(&core.state().network_chain)` after an
`Action::NetworkChanged` and from time to time (`bootstrap::CACHE_REFRESH`). To run the bootstrap as a separate step,
`ServiceConfig::seed_plan(path)` says whether one is needed and `bootstrap::run(&plan)` performs it.

## Example: an echo service with one pseudo-user

`examples/echo.rs` (`cargo run -p ircu3-service --example echo -- service.toml`); `tests/echo.rs` runs the same logic
against an in-process mesh of two hubs. The grant it needs: `scopes = ["pseudo"]`, `nicks = ["Echo"]`.

```rust
use std::sync::Arc;

use ircu3_service::runner::Clock;
use ircu3_service::tls::TlsConnector;
use ircu3_service::types::{Incarnation, MsgKind, MsgTarget, SessionId, Time};
use ircu3_service::{Event, PseudoUser, Runner, ServiceConfig, ServiceCore};

#[derive(Default)]
struct Echo {
    me: Option<SessionId>,
}

impl Echo {
    fn on_event(&mut self, core: &mut ServiceCore, now: Time, event: Event) {
        match event {
            Event::Ready => {
                // Still there (a heal, a restore), or introduce it (a start, a restart).
                let me = core.pseudo_users().into_keys().next();
                self.me = me.or_else(|| {
                    core.introduce(now, PseudoUser::new("Echo", "echo", "services.example.net", "Echo"))
                        .ok()
                });
            }
            Event::Message { message, .. } if message.kind == MsgKind::Privmsg => {
                let Some(me) = self.me else { return };
                let text = format!("echo: {}", message.text);
                let _ = core.send(now, me, MsgTarget::User(message.from), MsgKind::Notice, &text);
            }
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ServiceConfig::load("service.toml".as_ref())?;
    let connector = TlsConnector::load(&cfg.node.network, &cfg.cert, &cfg.key)?;
    let clock = Clock::new();
    let now = clock.now();
    let core = ServiceCore::with_peers(cfg.node, cfg.peers, Incarnation(now.wall_ms), now);
    let mut echo = Echo::default();
    Runner::with_clock(core, Arc::new(connector), clock)
        .run(move |core, now, event| echo.on_event(core, now, event))
        .await;
    Ok(())
}
```

## Registration checks, SASL and stealth names

```rust
Event::Check { from, key, query } => {
    // "CHECK <nick> <user> <ip> <host> <account|*> :<realname>" (dronecheck), "VERIFY …", or a custom template
    let verdict = if over_limit(&query) { "NO Connection limit exceeded" } else { "OK" };
    let _ = core.reply_check(now, from, key, verdict);
}
Event::Sasl { from, id, request } => {
    let verdict = match request {
        AuthRequest::Plain { authcid, password, .. } => check_password(&authcid, &password),
        AuthRequest::External { cert_sha256, authzid } => check_cert(&cert_sha256, &authzid),
    };
    let _ = core.reply_sasl(now, from, id, verdict); // SaslVerdict::Success { account, account_id } or Failure
}
Event::Directed { from, id, name, sender, text, .. } => {
    // e.g. "Uworld@x.undernet.org": a module without a pseudo-user
    let known = modules.handles(&name);
    let _ = core.reply_directed(now, from, id, known);
    if known {
        modules.dispatch(&name, sender, &text);
    }
}
```

A registration check reaches you when a `[[registration.check]]` of the signed config names your server; SASL when a
server's `node.toml` has `[sasl] backend = "service"` naming you; a directed message when a user writes to
`name@<your server name>`. All are directed mesh queries: only your answer counts, and for checks and SASL only while
your grant holds `query.answer` / `sasl.answer`.

Checks also come from ircu2 servers behind the P10 gateway whose iauthd is configured to ask your server: the
gateway passes iauthd's line on unchanged (`from` is the gateway member) and your `reply_check` answers go back to
iauthd as `XR`. Answer them like any check; the query is iauthd-c's (`CHECK <nick> <user> <ip> <host> <account|*>
:<realname>`, `VERIFY …`, or what that iauthd is configured to send). `CheckDone` follows when the client left
(`disconnect`, iauthd's `DISCONNECT`), registered on the ircu2 server, or its server left, or after 10 minutes
without a reply; a check you answered `OK` or `NO` gets none.

## XQUERY and account lookups

```rust
// ccontrol needs an offline account's id from GNUWorld's mod.cservice (cservice.cc doXQIsCheck):
let request = core.xquery(now, "channels.undernet.org", "ccontrol-7", "ISUSER +alice")?;
// … then, for that request, `ISUSER YES <id>:<user_name>:<flags> …`, `ISUSER NO +<name> …` and last `ISUSER EOL`:
Event::XReply { request, text, .. } if text == "ISUSER EOL" => {
    let _ = core.xquery_done(now, request);
}
// The same from the policy backend, without parsing a module's replies:
let request = core.account_lookup(now, "alice")?;
Event::AccountLookup { request, result: AccountLookupResult::Found { name, id }, .. } => { /* … */ }
// Another service member asks you:
Event::XQuery { from, routing, query } => {
    let _ = core.xreply(now, &from, &routing, &answer(&query));
}
```

## Stability

The calls above, `Event`, `Action`, `SubmitError`, `PseudoUser` and `Frozen` are the surface services build on; new
events and actions may be added (match with a `_` arm). Everything replicated follows the rules versions of the crates
you link: when a new rules version is released, upgrade services before the hubs activate it (a service never holds
activation back and halts on a version it does not know).
