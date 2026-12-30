# Code map

Where things live in ircu3, and which IRCu (ircu2) source each IRC command follows. Paths are relative to the
repository root; IRCu paths are relative to ircu2's tree (`ircd/m_<command>.c`, `ircd/parse.c` and so on).

## Design rules

Every change keeps to these:

- All node state is serialisable, for handover.
- Users are addressed internally by a 128-bit session ID.
- Authentication goes through a trait.
- No OS calls outside `crates/platform` and `crates/host`.
- `core`, `node` and `irc` are sans-IO and deterministic: no async, clocks, randomness, I/O or hash maps.
- Every semantic change to `apply` is gated by a numbered rules version, activated network-wide.

## Crates

| Crate | Role | Start reading at |
| --- | --- | --- |
| `crates/core` (`ircu3-core`) | Pure event core: IDs, HLC, the `Payload` enum, canonical encoding, replicated `State`, `apply`, rules versions, burst merge, the ordered log, the signed network config | `event.rs` (payloads), `state.rs`, `apply.rs` and `apply_*.rs`, `rules.rs`, `merge.rs` |
| `crates/node` (`ircu3-node`) | Sans-IO mesh node `Node::handle(now, Input) -> Vec<Output>`: delivery, acks, replay, liveness and majority, split bookkeeping, rebase, restart, the Hydra lease | `node.rs`, `io.rs` (`Input`, `Output`, `InjectOp`), `delivery.rs`, `split.rs` |
| `crates/irc` (`ircu3-irc`) | Sans-IO IRC layer: line codec, registration, commands, the per-client view and its diffs, `Server` hosting a `Node` and the client connections | `server.rs`, `conn.rs`, `commands/mod.rs`, `view.rs`, `diff.rs`, `render.rs`, `numeric.rs` |
| `crates/host` (`ircu3-host`) | The server runtime as a library: tokio shell, TLS, `node.toml`/`gateway.toml`/`network.toml` (one parser, keys checked per `launch::Profile`), the process (`process.rs`: start, signals, serve loop, `REHASH`), admin HTTP API, DNS/ident, P10 links, hot reload, `upgrade` | `process.rs`, `launch.rs`, `runtime.rs`, `config.rs`, `admin.rs`, `handover/` |
| `crates/ircd` | The `ircd` binary (`Profile::Server`): a hub or leaf serving IRC clients; `ircd upgrade`, `ircd hash-password`, `ircd network …` | `main.rs`, `netsync.rs` (`network pull`, `push`, `edit`) |
| `crates/gateway` (`ircu3-gateway`) | The `ircu3-gateway` binary (`Profile::Gateway`): the gateway member hosting the P10 border, no clients (operating it: [gateway.md](gateway.md)); `ircu3-gateway upgrade`; a real-process upgrade test with a linked P10 server | `src/main.rs`, `tests/upgrade.rs` |
| `crates/sim` (`ircu3-sim`) | Deterministic simulator: seeded world of `irc::Server`s with virtual time, faults and simulated clients; a scripted P10 tree on the border's link (`p10peer.rs`) | `world.rs`, `faults.rs`, `p10peer.rs`, `tests/` |
| `crates/harness` (`ircu3-harness`) | `Network` trait with simulator and Docker backends, async IRC test client, oracle; `irc_up` and `hydra_demo` run `ircu3-admin` in-process (`admin_ui.rs`) | `network.rs`, `oracle.rs`, `irc_client.rs` |
| `crates/admin` (`ircu3-admin`) | The optional network admin web UI: talks to one hub's admin API, mesh map with link states from both ends' beacon reports, network config editor (drafts, paste, review, sign and apply with `If-Match`, rebase, outcome check) and history, sign-in and sessions, audit log; plain HTML/CSS/ES modules compiled in (`assets/`) | `src/links.rs` (map model), `src/api.rs` (routes), `src/netedit.rs` (editor logic), `src/api/network.rs` (editor routes), `src/session.rs`, `src/meshview.rs`, `assets/js/` |
| `crates/scenarios` (`ircu3-scenarios`) | Acceptance scenarios, written once and run on both backends | `tests/` |
| `crates/platform` (`ircu3-platform`) | The only OS-specific and unsafe code: kTLS, descriptor passing, pidfd, `sd_notify`, client socket probes (`TCP_USER_TIMEOUT`, read-closed) | `lib.rs` |
| `crates/service` (`ircu3-service`) | The library a Rust service links to run as a service member: sans-IO `ServiceCore` over the irc `Server`, a tokio `Runner`, the TLS mesh connector, `service.toml`, joining from a seed | `README.md`, `src/core.rs`, `src/runner.rs`, `src/bootstrap.rs` |
| `crates/bootstrap` (`ircu3-bootstrap`) | Joining from a seed, shared by the ircd and service members: the joiner's TLS request, chain and member checks, the choice among seeds, the network cache file and keeping it current | `lib.rs` |
| `crates/p10` (`ircu3-p10`) | Sans-IO P10 protocol for the ircu2 border: base64 numerics and IPs, the token table, line splitting, typed parse and render (BURST packing), the peer mirror, the mesh projection, the outbound diff and the inbound translation to mesh operations | `lib.rs`, `parse.rs` (`Message`), `mirror.rs`, `diff.rs`, `translate.rs` |

`core`, `node`, `irc` and `p10` hold no async, clock reads, randomness, I/O or `HashMap`.

## How a command flows

1. `crates/irc/src/conn.rs` decodes the line (`line.rs`) and applies the input flood limits (`flood.rs`).
2. The connection answers some commands itself (see [Commands of the connection](#commands-of-the-connection)).
   Every other line of a registered client goes to `commands::dispatch` (`crates/irc/src/commands/mod.rs`), which
   looks it up in `COMMANDS` (IRCu's `msgtab` in `parse.c`); a command not listed there gets `421`.
3. The handler checks the command against the merged state and answers IRCu's numerics at once. A command that
   changes replicated state is injected as an `InjectOp` (`crates/node/src/io.rs`). The node turns it into an event,
   and core `apply` still decides whether it takes effect.
4. Nothing echoes a state change directly: `server/delivery.rs` flushes each client's view (`view.rs` `project`),
   `diff.rs` computes the lines that take the client from what it was shown to the new view, and `render.rs` writes
   them as the client's capabilities say (`extended-join`, `chghost`, `account-tag`, …). Messages (PRIVMSG, NOTICE,
   TAGMSG, WALLOPS, WALLCHOPS, …) are not state: they are submitted to the mesh (`Server::submit_message`) and
   delivered by `server/delivery.rs` (`echo-message`, the `account` tag, `CLIENTTAGDENY`, and the
   receiver's `+d`, `+R`, `+c` and SILENCE: `channel_recipient`, `private_recipient`).
5. A line with a `label` tag (IRCv3 labeled-response) is wrapped by the connection in `ConnEvent::LabelStart`/
   `LabelEnd`; `server/label.rs` captures what the server sends that connection meanwhile, including the view flush
   that renders the command's mesh event, and answers with `ACK`, one labeled line or a `labeled-response` batch.

## Commands of registered clients

One file per command in `crates/irc/src/commands/`, named after IRCu's `m_<command>.c`. Each module's doc names
the IRCu function and line it follows. Tests are in `<command>/tests.rs` next to the file. Where a command's tests
use more than one harness, they are split into `<command>/tests/<harness>.rs`. The harnesses are in
`commands/tests/{channel,user,oper,query}.rs`.

"Apply" names the `InjectOp` and the core payload applied for it; "local" means the reply comes from the merged
state or from this server, with no event. Every command is implemented. `ignore.rs` is IRCu's `m_ignore` for the
server-to-server and services commands a client may send (see [IRCu commands not implemented](#ircu-commands-not-implemented)).

| Command | IRCu source | ircu3 file | Numerics | Apply | Tests |
| --- | --- | --- | --- | --- | --- |
| ADMIN | `m_admin.c` | `admin.rs` (remote form: `crates/irc/src/server/remote.rs`) | 256 257 258 259, 402 481 (`hunt_server`) | local, or a remote query | `admin/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| AWAY | `m_away.c` | `away.rs` | 305 306 | `InjectOp::Away` → `Away` | `away/tests.rs` |
| CLEARMODE | `m_clearmode.c` | `clearmode.rs` (checks shared with `opmode.rs`) | 403 461 481 517 | `InjectOp::ClearMode` → `ClearMode` | `clearmode/tests.rs` |
| CLOSE | `m_close.c` | `close.rs` | 362 363 481 | local (closes unregistered connections) | `close/tests.rs` |
| CNOTICE | `m_cprivmsg.c`, `s_user.c` `whisper` | `cnotice.rs` → `cprivmsg.rs` `whisper` | 401 403 441 442 461 489 | message, not state (no target-change limit) | `cprivmsg/tests.rs`, `crates/sim/tests/messaging.rs` |
| CONNECT | `m_connect.c` | `connect.rs` (remote form: `crates/irc/src/server/remote.rs`) | 402 461 481; notices | `Input::LinkDial`, or a remote query | `connect/tests.rs`, `crates/sim/tests/oper_commands.rs` |
| CPRIVMSG | `m_cprivmsg.c`, `s_user.c` `whisper` | `cprivmsg.rs` | 301 401 403 441 442 461 477 489 | message, not state (no target-change limit) | `cprivmsg/tests.rs` |
| DIE | `m_die.c` | `die.rs` | 481; notices | `ServerOutput::Die` (ircd stops) | `rehash/tests.rs` |
| GET | `m_get.c` | `get.rs` (feature table in `set.rs`) | 284 461 481 493 | local | `set/tests.rs` |
| GLINE | `m_gline.c`, `gline.c` | `gline.rs` (checks, notices: `crates/irc/src/bans.rs`, `crates/irc/src/server/bans.rs`) | 280 281 402 461 465 481 512 515 517 518 519 520; notices; IRCu's local forms (a target server, `>`/`<`) `481` (no local G-lines) | `InjectOp::Gline` → `GlineSet` | `gline/tests.rs`, `crates/sim/tests/bans.rs` |
| HELP | `m_help.c` | `help.rs` | none (NOTICE lines: the commands a client can use, in `msgtab` order) | local | `help/tests.rs` |
| HYDRA | none (ircu3's own) | `hydra.rs` → `crates/irc/src/server/hydra.rs` | `FAIL HYDRA` | `InjectOp::Hydra{Enable,Attach,Detach,Promote,Rekey,Ack}` → `Hydra*` | `crates/irc/src/server/hydra/tests.rs`, `crates/sim/tests/hydra.rs` |
| INFO | `m_info.c` | `info.rs` (remote form: `crates/irc/src/server/remote.rs`) | 371 374, 402 481 | local, or a remote query | `info/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| INVITE | `m_invite.c` | `invite.rs` | 301 341 346 347 401 403 442 443 461 482; 477 for `+R` | `InjectOp::Invite` → `ChannelInvite` | `invite/tests/{channel,query}.rs` |
| ISON | `m_ison.c` | `ison.rs` | 303 461 | local | `ison/tests.rs` |
| JOIN | `m_join.c` | `join.rs` | 403 405 461 469 471 473 474 475 477; 332 333 353 366 from the view diff | `InjectOp::Join` → `ChannelJoin` (`JOIN 0`: `InjectOp::Part`) | `join/tests.rs`, `tests/chanmodes.rs` |
| JUPE | `m_jupe.c`, `jupe.c` | `jupe.rs` | 282 283 402 437 461 481 514 515 517; notices (naming the operator: `Jupe::set_by`); IRCu's local forms `481` (no local jupes) | `InjectOp::Jupe` → `JupeSet` | `jupe/tests.rs` |
| KICK | `m_kick.c` | `kick.rs` | 401 403 441 461 482 484 | `InjectOp::Kick` → `ChannelKick` | `kick/tests.rs` |
| KILL | `m_kill.c` | `kill.rs` (effects in `crates/irc/src/server/oper.rs`) | 401 461 481 483 484; `KILL`/`ERROR` to the victim | `InjectOp::Kill` → `UserKill` | `kill/tests.rs`, `crates/sim/tests/oper_commands.rs` |
| LINKS | `m_links.c` | `links.rs` (model in `servers.rs`; remote form: `crates/irc/src/server/remote.rs`) | 364 365 402 481; a notice under `HIS_LINKS` | local, or a remote query | `links/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| LIST | `m_list.c`, `hash.c` `list_next_channels` | `list.rs` | 321 322 323 334 | local | `list/tests.rs` |
| LUSERS | `m_lusers.c` | `lusers.rs` (remote form: `crates/irc/src/server/remote.rs`) | 251 252 253 254 255, 402 481 | local, or a remote query | `lusers/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| MAP | `m_map.c` | `map.rs` (model in `servers.rs`) | 015 017; a notice under `HIS_MAP` | local | `map/tests.rs` |
| MODE | `m_mode.c`, `channel.c` `mode_parse`, `s_user.c` `set_user_mode` (`crate::umode`) | `mode.rs` | 008 221 324 329 348 349 367 368 396 401 403 441 442 461 467 472 478 482 484 501 502 525 | `InjectOp::Mode` → `ChannelMode`; `InjectOp::UserMode` → `UserMode` | `mode/tests/{channel,user,oper}.rs`, `tests/chanmodes.rs`, `tests/umodes.rs` |
| MONITOR | none (IRCv3 `MONITOR`; network feature `monitor`, off by default) | `monitor.rs` (list and notifications: `crates/irc/src/server/monitor.rs`) | 461 730 731 732 733 734; 421 while off | local (per connection; notified after each view flush) | `monitor/tests.rs`, `crates/sim/tests/ircv3.rs` |
| MOTD | `m_motd.c` | `motd.rs` (lines from `crates/irc/src/conn.rs` `motd_lines`; remote form: `crates/irc/src/server/remote.rs`) | 372 375 376 422, 402 481 | local, or a remote query | `motd/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| NAMES | `m_names.c` | `names.rs` (remote form `NAMES [-D] <channel> <server>`, operators only: `crates/irc/src/server/remote.rs`) | 353 355 366, 402 481 (`hunt_server`, `MustBeOper`) | local, or a remote query | `names/tests.rs`, `tests/chanmodes.rs`, `crates/sim/tests/remote_queries.rs` |
| NICK | `m_nick.c`, `hash.c` `isNickJuped` | `nick.rs` (nick jupes: `rules::is_nick_juped`) | 431 432 433 437 438 | `InjectOp::NickChange` → `NickChange` | `nick/tests/{user,oper}.rs`, `crates/sim/tests/features.rs` |
| NOTICE | `m_notice.c`, `ircd_relay.c` | `notice.rs` → `relay.rs` (`@#chan`: `wallchops.rs`) | 411 412 417 439; 404 for `+c`/`+C`; 413 414 for an operator's `$mask` | message, not state (`$<server mask>`/`$@<host mask>` of an operator: a tagged broadcast, `server/delivery.rs` `deliver_masked`) | `notice/tests.rs`, `relay/tests.rs`, `wallchops/tests.rs`, `tests/chanmodes.rs`, `crates/sim/tests/masked_messages.rs` |
| OPER | `m_oper.c` | `oper.rs` → `crates/irc/src/server/oper.rs` (entries and user modes in `crates/irc/src/oper.rs`; services' grants at login: `Server::apply_service_oper`) | 008 221 381 461 464 491 532; class `NOTICE` | `InjectOp::UserMode` → `UserMode` `Oper { grant }`/`Deoper` | `oper/tests.rs`, `crates/sim/tests/opers.rs`, `crates/sim/tests/oper_commands.rs` |
| OPMODE | `m_opmode.c` | `opmode.rs` (parsing: `mode.rs` `parse_modes`); `421` unless `features.opmode` | 401 403 421 441 461 467 472 478 481 517 525 | `InjectOp::OperMode` → `OperMode` | `opmode/tests.rs` |
| PING | `m_ping.c` `mo_ping` | `ping.rs` (only `PING <origin> <server>` naming another server; the connection answers the rest; remote answer: `crates/irc/src/server/remote.rs`, P10: `crates/irc/src/server/border.rs` `p10_pong`) | 402; `PONG <server> <origin>` from that server, the origin of an operator cut at 64 bytes | a remote query (operators), else local | `crates/irc/src/conn/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| PART | `m_part.c` | `part.rs` | 403 442 461 | `InjectOp::Part` → `ChannelPart` | `part/tests.rs`, `tests/chanmodes.rs` |
| PRIVMSG | `m_privmsg.c`, `ircd_relay.c` | `privmsg.rs` → `relay.rs` | 301 401 403 404 411 412 417 439; 477 for `+R`; 413 414 for an operator's `$mask` | message, not state (a delayed member's first one: `InjectOp::Reveal` → `ChannelReveal` before it; `$<server mask>`/`$@<host mask>` of an operator: a tagged broadcast, `server/delivery.rs` `deliver_masked`) | `privmsg/tests.rs`, `relay/tests.rs`, `tests/chanmodes.rs`, `crates/sim/tests/masked_messages.rs` |
| PRIVS | `m_privs.c` | `privs.rs` | 270 401 481 | local (replicated privileges) | `privs/tests.rs` |
| QUIT | `m_quit.c` | `quit.rs` → `crates/irc/src/server.rs` `Server::quit_command` | none (`ERROR`) | `InjectOp::Quit` → `UserQuit` | `quit/tests.rs` |
| REHASH | `m_rehash.c` | `rehash.rs` → `ServerOutput::Rehash` / `ServerInput::Reconfigure` (`crates/host/src/process.rs` `rehash`, also on SIGHUP) | 382 481 | local | `rehash/tests.rs` |
| RESET | `m_reset.c` | `reset.rs` (feature table in `set.rs`) | 284 461 481 493 | local | `set/tests.rs` |
| RESTART | `m_restart.c` | `restart.rs` → `ServerOutput::Restart` (ircd: hot-reload upgrade) | 481 | local | `rehash/tests.rs` |
| SET | `m_set.c`, `ircd_features.c` | `set.rs` | 284 461 481 493 494 | local (this server's features) | `set/tests.rs` |
| SETNAME | none (IRCv3 `setname`; network feature `setname`, off by default) | `setname.rs` (`SETNAME` lines: `diff.rs` `ClientLine::Realname`, `render.rs`) | 461; `FAIL SETNAME INVALID_REALNAME`; 421 while off | `InjectOp::Realname` → `UserRealname` | `setname/tests.rs`, core `tests/ircv3.rs`, `crates/sim/tests/ircv3.rs` |
| SILENCE | `m_silence.c`, `s_user.c` `is_silenced` | `silence.rs` (list rules: core `silence.rs`, `rules::is_silenced`) | 271 272 511 520 | `InjectOp::Silence` → `UserSilence` | `silence/tests.rs`, core `tests/silence.rs`, `crates/sim/tests/messaging.rs` |
| SQUIT | `m_squit.c` | `squit.rs` | 402 461 481; notices | `Input::LinkDrop` | `squit/tests.rs`, `crates/sim/tests/oper_commands.rs` |
| STATS | `m_stats.c`, `s_stats.c` | `stats.rs` (remote: `crates/irc/src/server/remote.rs`; what `l`, `m`, `t`, `w` count: `crates/irc/src/server/local_stats.rs`; `v`/`V` and the network config queries: `stats/netconf.rs`) | 211-250 (per query; `J`: 222, the nick jupes; `k`: 219 alone, no `Kill` blocks; `v`/`V`: 236) 219 249 402 481 | local, or a remote query | `stats/tests.rs`, `stats/netconf/tests.rs`, `nick/tests/oper.rs` (`J`), `crates/sim/tests/oper_commands.rs`, `crates/sim/tests/remote_queries.rs` |
| TAGMSG | the fork's `m_tagmsg.c`, `ircd_relay.c` | `tagmsg.rs` → `relay.rs` | 301 401 403 404 411 417 421 439 | message, not state | `tagmsg/tests.rs`, `relay/tests.rs` |
| TIME | `m_time.c` | `time.rs` (remote form: `crates/irc/src/server/remote.rs`) | 391, 402 481 | local, or a remote query | `time/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| TOPIC | `m_topic.c` | `topic.rs` | 331 332 333 403 404 442 461 482 | `InjectOp::Topic` → `ChannelTopic` | `topic/tests.rs`, `tests/chanmodes.rs` |
| TRACE | `m_trace.c` | `trace.rs` (remote: `crates/irc/src/server/remote.rs`) | 200 203 204 205 206 209 262 402 481 | local, or a remote query | `trace/tests.rs`, `crates/sim/tests/oper_commands.rs` |
| USERHOST | `m_userhost.c` | `userhost.rs` | 302 461 | local | `userhost/tests.rs` |
| USERIP | `m_userip.c` | `userip.rs` | 340 461 | local (replicated IP) | `userip/tests.rs`, `crates/sim/tests/messaging.rs` |
| VERSION | `m_version.c` | `version.rs` (remote form: `crates/irc/src/server/remote.rs`) | 351 005, 402 481 | local, or a remote query | `version/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| WALLCHOPS | `m_wallchops.c` | `wallchops.rs` (delivery: `server/delivery.rs`) | 403 404 411 412 417 | message: `MsgKind::Wallchops` | `wallchops/tests.rs`, `crates/sim/tests/messaging.rs` |
| WALLOPS | `m_wallops.c` | `wallops.rs` | 461 481 | message: `MsgKind::Wallops` broadcast | `wallops/tests.rs`, `crates/sim/tests/oper_commands.rs` |
| WALLUSERS | `m_wallusers.c` | `wallusers.rs` (delivery in `wallops.rs`) | 461 481 | message: `MsgKind::Wallusers` broadcast | `wallusers/tests.rs` |
| WALLVOICES | `m_wallvoices.c` | `wallvoices.rs` → `wallchops.rs` | 403 404 411 412 417 | message: `MsgKind::Wallvoices` | `wallchops/tests.rs`, `crates/sim/tests/messaging.rs` |
| WHO | `m_who.c`, `whocmds.c` (the `e` selector: ircu2 PR #98) | `who.rs`, `who/whox.rs` | 315 352 354 416 | local | `who/tests.rs` |
| WHOIS | `m_whois.c` | `whois.rs` (remote form: `crates/irc/src/server/remote.rs`) | 301 311 312 313 317 318 319 320 330 338 401 402 416 431 671 | local, or a remote query (`WHOIS <server> <nick>`) | `whois/tests.rs`, `crates/sim/tests/remote_queries.rs` |
| WHOWAS | `m_whowas.c`, `whowas.c` | `whowas.rs` (history in `crates/irc/src/whowas.rs`; remote form: `crates/irc/src/server/remote.rs`) | 301 312 314 369 406 431, 402 481 | local (this server's history), or a remote query (that server's) | `whowas/tests.rs`, `crates/sim/tests/whowas.rs`, `crates/sim/tests/remote_queries.rs` |

Shared modules in `crates/irc/src/commands/`:

| File | What | IRCu |
| --- | --- | --- |
| `common.rs` | Channel command context (`Ctx`: 401 403 442 461 482), `hunt_server` and `hunt_query` (402 481, remote queries), dates, `421` (`not_implemented`) | `s_user.c` `hunt_server_cmd`, `s_misc.c` `myctime` and `date`, `parse.c` `m_not_oper` |
| `ignore.rs` | IRCu's `m_ignore`: `ACCOUNT`, `BURST`, `CONFIG`, `CREATE`, `DESTRUCT`, `END_OF_BURST`, `EOB_ACK`, `ERROR`, `POST`, `RPONG`, `SLINE`, `XQUERY` (`421` to an operator: `mo_xquery` is not ported), `XREPLY` from a registered client get no reply | `parse.c` `msgtab`, `m_ignore` |
| `query.rs` | The query context and the visibility rules of WHO/WHOIS/WHOWAS/NAMES/LIST/ISON/USERHOST (416) | `m_who.c`, `m_whois.c` |
| `relay.rs` | The PRIVMSG/NOTICE/TAGMSG relay; client tags and the `+R` `477` shared with WALLCHOPS, CPRIVMSG and INVITE | `ircd_relay.c`, `s_user.c` `send_reply_blocked_unauth_user` |
| `servers.rs` | The mesh model behind MAP and LINKS, and the HIS notice | `m_map.c`, `m_links.c` |
| `tests/` | Test harnesses and tests that span several commands (`chanmodes.rs`: the channel modes and delayed joins, and the absence of `&` channels) | |

## Commands of the connection

`crates/irc/src/conn.rs` answers these before a line reaches `commands::dispatch`, because they depend on
registration state:

| Command | IRCu source | ircu3 |
| --- | --- | --- |
| CAP | `m_cap.c` (and the labeled-response branch's cap dependencies) | `ClientConn::on_cap`, `caps.rs` (`[caps]` toggles; the caps `setname`, `standard-replies`, `sts` by the network's `[features]`) |
| AUTHENTICATE | the fork's `m_sasl.c` | `ClientConn::on_authenticate`, `sasl.rs`; account check by the policy service (`crates/host/src/policy`, `PolicyAuth` behind `auth::AuthBackend`; without `[policy]` `auth::NoSasl` and no `sasl` capability; tests: `policy/fake.rs`); or relayed to the P10 services (`[sasl] backend = "p10"`: `crates/irc/src/sasl_relay.rs`, `SaslState::relay_authenticate`, `server/sasl_relay.rs`, the border's `server/border/sasl.rs`; tests `border/tests/sasl.rs`, sim `p10_sasl_relay`); after registration `ConnEvent::LoggedIn` → `Server::logged_in` (`server/registration.rs`) |
| PASS | `m_pass.c` | `ClientConn::on_line` (`462` once registered) |
| SERVER | `parse.c` `m_registered` | `ClientConn::on_line` (`462` once registered; before registration `451`: servers do not link through client ports) |
| POST (before registration) | `parse.c` `m_quit` | `ClientConn::on_line` (closes as `QUIT`; registered: `ignore.rs`) |
| NICK (before registration) | `m_nick.c` `m_nick` | `ClientConn::on_nick` (nick jupes: `ConnCtx::nick_jupes`) |
| USER | `m_user.c` | `ClientConn::on_user` (`462` once registered) |
| PING, PONG | `m_ping.c`, `m_pong.c`; `parse.c` `m_unregistered` | `ClientConn::on_line` (`PING` before registration: `451`; a registered client's `PING` naming another server goes to `commands/ping.rs`) |
| QUIT (before registration) | `m_quit.c` | `ClientConn::on_line` |
| WEBIRC | `m_webirc.c` | `ClientConn::on_webirc`; checks in `lookup.rs`, `server/lookup.rs` |
| HYDRA ATTACH | none (ircu3's own) | `ClientConn::on_hydra`, `hydra.rs` |

Registration itself (the welcome burst: `001`–`005`, LUSERS and MOTD) is `crates/irc/src/server/registration.rs`. It
introduces the user with `UserIntroduce` (IP, TLS, the `USER` modes, the SASL account) and ends with
`396` and the user mode line (`registration_modes`).

## IRCu commands not implemented

| Command | IRCu source | ircu3 |
| --- | --- | --- |
| SLINE, XQUERY, XREPLY, CONFIG, ACCOUNT | `m_sline.c`, `m_xquery.c`, `m_xreply.c`, `m_config.c`, `m_account.c` | Services. A client's is ignored, as IRCu's `m_ignore` (`ignore.rs`); an operator's `XQUERY` (`mo_xquery`) is `421`. S-lines themselves come from the spam filter's P10 `SL` (see "Where to find") |
| SETTIME, RPING, UPING, ASLL, DESYNCH, PROTO, HASH | `m_settime.c`, `m_rping.c`, `m_uping.c`, `m_asll.c`, `m_desynch.c`, `m_proto.c`, `m_hash.c` | Not ported: `421` |
| POST | `parse.c` | Before registration the connection quits (`m_quit`); after it ignored |

IRCu's server-to-server handlers (`m_server.c`, `m_burst.c`, `m_create.c`, `m_destruct.c`, `m_endburst.c`,
`m_error.c`, `m_rpong.c`) have no counterpart: servers form a mesh that replicates events (`crates/node`), not a P10
tree. A client sending one of these is ignored (`ignore.rs`), `SERVER` is `462`, as IRCu's `msgtab` says. The P10
border ([docs/design/p10-border.md](design/p10-border.md)) speaks them to an ircu2 network or GNUWorld: its core
ports these handlers' TS rules to `crates/core/src/p10.rs` (`strict`) and applies P10 lines in
`crates/core/src/apply_p10.rs`; the link glue is `crates/irc/src/server/border.rs`.

## Where to find

| What | Where |
| --- | --- |
| The command table | `crates/irc/src/commands/mod.rs` `COMMANDS` |
| Numeric texts (worded as `s_err.c`) | `crates/irc/src/numeric.rs` (builders) and `numeric/{registration,modes,info,query,channel,bans,oper,errors}.rs` (one file per area; later stages add to theirs) |
| `005` tokens, `004` mode lists | `crates/irc/src/isupport.rs` (IRCu's `supported.h` set), `crates/irc/src/server.rs` `myinfo_modes` |
| User modes, oper blocks, `set_user_mode`, operator status (`Server::oper_of`) | `crates/irc/src/oper.rs`, `crates/irc/src/server/oper.rs`; user modes (all of `userModeList`, `396`, host-change hints) in `crates/irc/src/umode.rs` |
| Displayed host (`+x`), receiver-side user mode checks (`+R`, `+c`) | `crates/core/src/rules.rs` `displayed_host`, `blocks_unauth`, `common_chans_drop` |
| Server notices (snomask) | `crates/irc/src/snomask.rs`, `crates/irc/src/server/notices.rs`; the network config notices `crates/irc/src/server/config_notice.rs` |
| Remote queries (`hunt_server_cmd`: STATS, TRACE, CONNECT, WHOIS, TIME, VERSION, ADMIN, INFO, MOTD, LUSERS, LINKS, WHOWAS `<server>`; `HIS_REWRITE`) | `crates/irc/src/remote.rs` (encoding), `crates/irc/src/server/remote.rs`, `crates/irc/src/commands/common.rs` `hunt_query` |
| Flood limits, target-change and nick-change throttling, IPcheck | `crates/irc/src/flood.rs`, `crates/irc/src/server/flood.rs`, `crates/irc/src/ipcheck.rs` |
| Connection classes, the flood throttle (read gate, caps, Hydra flood rules) | `crates/irc/src/config.rs` (`ConnClass`, `FloodConfig`), `crates/irc/src/conn.rs` (`ConnEvent::ReadGate`), `crates/irc/src/server/flood.rs` (`read_gate`, `client_sendq`), `crates/irc/src/server/bans.rs` (class at admission), `crates/irc/src/server/hydra.rs` (`flood_ends_session`, `promote`); `crates/host/src/runtime/pump.rs` (`Reader::gate`), `runtime/client.rs`, `runtime/actor.rs`; `crates/platform/src/linux/sock.rs` (`TCP_USER_TIMEOUT`, read-closed probe) |
| DNS, ident, WEBIRC | `crates/irc/src/lookup.rs`, `crates/irc/src/server/lookup.rs`, `crates/host/src/lookup.rs` |
| Client listeners with options (`[[port]]`: WebSocket, PROXY protocol, Cloudflare, `mask`; ircu2 `websocket.c`, `feat/proxy-protocol`) | `crates/host/src/config/ports.rs`; WebSocket handshake and framing `crates/host/src/ws.rs` (tests `ws/tests.rs`); PROXY v1/v2 parser `crates/host/src/proxy.rs`; the pre-admission phase (header, TLS, upgrade, admission on the real address) `crates/host/src/runtime/client/preamble.rs`; framing in the actor (`LinkEntry::ws`, `runtime/actor.rs`), across a hot reload `ClientRecord::ws`; no ident for proxied addresses `PeerInfo::proxied` (`crates/irc/src/server/lookup.rs`); tests `runtime/tests/websocket.rs`, `tls.rs` (`wss_*`, `the_proxy_header_comes_before_the_tls_handshake`), `runtime/handover/tests.rs` (`a_websocket_client_crosses_a_handover_mid_frame`) |
| Registration, quits, the sweep, server-side closes (`ERROR :Closing Link: <nick> by <server> (<reason>)`, IRCu `exit_client`) | `crates/irc/src/server/registration.rs` (`close_conn`) |
| G-lines, jupes, `[[client]]` checks at registration, their notices (bans are network-wide) | `crates/irc/src/bans.rs`, `crates/irc/src/server/bans.rs`, `crates/core/src/apply_ban.rs` |
| S-lines (ircu2 `sline.c`, `m_sline.c`; `[sline]` in the signed config, the spam filter a service member with `sline`): records and `ms_sline`'s update rules, the spam filter's `ServiceAct::Sline`, P10 `SL` ignored, the regex engine and captures, holds, verdicts by directed mesh query, part/quit reasons, `STATS s` | `crates/core/src/sline.rs`, `crates/core/src/apply_service.rs`, `crates/p10/src/parse.rs` (`Body::Sline`), `crates/irc/src/sline.rs`, `crates/irc/src/server/sline.rs`, `crates/irc/src/server/service.rs`; tests `crates/irc/src/sline/tests.rs`, `crates/irc/src/server/border/tests/sline.rs`, `crates/sim/tests/services.rs`, `crates/sim/tests/p10.rs` (`p10_sline_is_ignored`) |
| Nick jupes (IRCu's `Jupe { nick }`, network-wide in the signed config) | `crates/core/src/netconfig.rs` `NetConfig::nick_jupes`, `crates/core/src/rules.rs` `is_nick_juped`; `[jupe] nick` in `crates/host/src/config.rs` `parse_network_nick_jupes` |
| What a client sees: view, diff, rendering | `crates/irc/src/view.rs`, `crates/irc/src/diff.rs`, `crates/irc/src/render.rs`; what a client can learn from the lines: `crates/irc/src/client_model.rs` |
| IRCv3 caps (IRCu's `capab.h`), their toggles | `crates/irc/src/caps.rs`; rendering in `render.rs`, deliveries in `server/delivery.rs` |
| IRCv3 beyond ircu2 (`setname`, `MONITOR`, bot mode `+B`, `standard-replies`, `sts`), switched by the signed config (`[features]`, all off) | `crates/core/src/netconfig.rs` `NetFeatures` (bit encoding), `crates/core/src/rules.rs` `features`; caps and `StsPolicy` in `crates/irc/src/caps.rs` (`[sts]` in `crates/host/src/config/blocks.rs`); `+B` in `crates/irc/src/umode.rs`, `335` in `commands/whois.rs`, `B` in `commands/who.rs`, the `bot` tag in `server/delivery.rs`; `005` tokens in `isupport.rs` |
| labeled-response, `ACK`, `BATCH`, LIST streaming, the resume batch | `crates/irc/src/server/label.rs` (ircu2 `feat/labeled-response` `label.c`, `m_ack.c`), `crates/irc/src/conn.rs` `request_label`; labeled remote answers in `crates/irc/src/server/remote.rs` |
| Replicated state and payloads | `crates/core/src/state.rs`, `crates/core/src/event.rs` |
| Channel keys (the casefolded name; no `&` channels), derived `+d`/`+z` | `crates/core/src/rules.rs` `casefold_rfc1459`, `valid_channel_name`, `was_del_joins`, `tls_insecure`; `crates/irc/src/commands/join.rs` (`&` names: 403) |
| Apply rules | `crates/core/src/apply.rs`, `crates/core/src/apply_*.rs` |
| Rules versions | `crates/core/src/rules.rs` (`INITIAL_RULES`, `SUPPORTED_MAX_RULES`, `UNRELEASED_MAX_RULES`); activation and the rules halt `crates/node/src/rules_gate.rs`, `crates/node/src/node/activation.rs`; the hot reload and activation notices: `crates/irc/src/server/reload.rs`, `crates/irc/src/server/notices.rs` |
| Netsplit merge | `crates/core/src/merge.rs`, `crates/node/src/split.rs` |
| P10 border, core: `P10Config` (`NetConfig::p10`, `check_p10`), `P10State` (`State::p10`), `P10Op` (`Payload::P10Ops`; `UserOpMode` for services' user `OM`), IRCu's strict TS rules with ircu2 citations (`m_burst.c`, `m_create.c`, `m_join.c`, `m_nick.c`, `m_topic.c`, `channel.c`) | `crates/core/src/p10.rs` (`strict`), `crates/core/src/apply_p10.rs`, `merge.rs` `merge_p10`; tests `crates/core/tests/p10.rs` |
| P10 border, node: `InjectOp::P10Ops`, `P10Refusal`, the batch caps (`MAX_P10_BATCH_OPS`, `MAX_P10_BATCH_BYTES`), backpressure (`P10_BACKLOG_HIGH`, `MAX_P10_BACKLOG`), the applied mark for the outbound diff | `crates/node/src/node/p10.rs`; tests `crates/node/src/node/tests/p10.rs`, `crates/sim/tests/p10_inject.rs` |
| Operator privileges, IP masks | `crates/core/src/privs.rs`, `crates/core/src/ipmask.rs` |
| Service members ([design](design/service-members.md)): `NetRole::Service`, grants and scopes, the apply check | `crates/core/src/service.rs` (`ServiceGrant`, `Scope`, `check`, `refusal`), `crates/core/src/apply_service.rs`, `apply.rs` step 3b; node `crates/node/src/node/service.rs` (inject), `node/activation.rs` (`activation_ids`); irc `crates/irc/src/server/service.rs` (`ServiceInput`, `ServiceEvent`, SASL to a service), `server/regcheck.rs` `Route::Service`; ircd `[sasl]` and `[[service]]` in `crates/host/src/config.rs`; the embedding `crates/service` (`ircu3-service`); sim `crates/sim/src/service.rs` (`FakeService`) |
| Registration checks (iauthd-c's `iauth_xquery` built in; operating.md "Registration checks"): the state machine and reply grammar, the server glue and transport, the border's `XQ`/`XR` relay to P10 servers, and a P10 server's checks for a service member (an ircu2 iauthd's `XQ … iauth:` relayed as `RemoteRequest::Iauth`, replies back as `XR`, `IauthDone` when the client registers or leaves) | `crates/core/src/regcheck.rs`, `crates/irc/src/regcheck.rs`, `crates/irc/src/server/regcheck.rs`, `crates/irc/src/server/border/xquery.rs`, `crates/irc/src/server/border/p10_checks.rs`; tests `crates/irc/src/regcheck/tests.rs`, `crates/irc/src/server/border/tests/xquery.rs`, `crates/irc/src/server/border/tests/p10_checks.rs`, `crates/sim/tests/p10.rs`, `crates/sim/tests/services.rs` (`an_ircu2_servers_iauthd_asks_a_service_member`) |
| Operator classes, grants and scope | `crates/core/src/oper.rs`; live resolution `rules::oper_authority`; config `NetConfig::oper_classes`; sweep `apply_user::sweep_oper_grants`; `ircd network sign` `[oper_class.*]` in `crates/host/src/config.rs` |
| Hydra | `crates/irc/src/hydra.rs`, `crates/irc/src/server/hydra.rs`, `crates/core/src/apply_hydra.rs`, `crates/node/src/lease.rs`; `HYDRA SERVERS` advice: `irc::hydra::advise`, `Server::hydra_advise`, signed `NetMember::client_address` (`netconfig::client_address_ok`, `NetConfig::uplinks`), harness `Topology::client_address`, `docker::fixed_client_addresses`; client `contrib/hydra-client/hydra_client.py` (`--auto`, `--standbys`) |
| Hot reload | `crates/irc/src/handover.rs`, `crates/irc/src/server/handover.rs`, `crates/host/src/handover/`, `crates/platform`; fixtures of older builds' blobs in `crates/host/tests/fixtures/` and `crates/irc/tests/fixtures/` |
| Config files | `crates/host/src/config.rs` (`[[client]]`, `[[class]]`, `[caps]` in `config/blocks.rs`; `[[port]]` in `config/ports.rs`; `[[kill]]` refused), `crates/irc/src/config.rs` |
| Example configs (every key, commented) | `examples/` (`node-hub.toml`, `node-leaf.toml`, `gateway.toml`, `service.toml`, `network.toml`); `crates/host/tests/examples.rs` loads each through its loader and fails when a loader takes a key the examples do not mention |
| Signed network config authoring (`ircd network sign`: `[features]`, `[limits]`, `[quorum]`, `[settings]`, `[jupe]`, `[p10]`); export of a running config as `network.toml` (`ircd network export`, `netadmin::to_network_toml`, `net_config_from_toml`) | `crates/host/src/netadmin.rs`, `crates/host/src/config.rs` `parse_network_*`; `ircd` CLI `crates/ircd/src/main.rs`, test `crates/ircd/tests/netconfig.rs` |
| Network config diff with warnings (`ircd network diff`, `netdiff::diff`, `ConfigDiff`; also the network config notices) | `crates/core/src/netdiff.rs` (re-exported as `ircu3_host::netdiff`) |
| Lost-update protection for `POST /network-config` (`GET /network-config`, `ETag`, `If-Match`/`If-None-Match` → `ExpectHead` in `Input::ProposeNetworkConfig`, `412 stale`) | `crates/node/src/io.rs` `ExpectHead`, `crates/node/src/node/network.rs` `propose_refusal`; `crates/host/src/admin.rs` `expected_head`, `running_config`; `RuntimeHandle::network_head`, `propose_network_expecting`; tests `crates/node/src/node/tests/network.rs`, `crates/host/src/runtime/tests/network.rs` `two_posts_from_the_same_base_the_second_is_412`; the CLI `crates/ircd/src/netsync.rs` (`ircd network pull`, `push`, `edit`: base file, `If-Match`, outcome check), tests `crates/ircd/tests/netsync.rs` |
| Joining from a seed (no `network.toml`: `[[seed]]`, `network_cache`, ALPN `ircu3-bootstrap/1`) | `crates/bootstrap/src/lib.rs` (verification, cache, joiner), `crates/host/src/bootstrap.rs` (the ircd's run and cache refresh), `crates/host/src/config/seed.rs` (node.toml without `network_config`), `crates/service/src/bootstrap.rs` and `config.rs` (service.toml without `network_config`, `NetworkCache`), `crates/host/src/runtime/link.rs` `serve_bootstrap` (seed side), `crates/host/src/process.rs` `run`/`serve` (bootstrap, cache refresh); harness `Topology::set_seed_join`, scenario `crates/scenarios/tests/seed_join.rs`; [design](design/seed-bootstrap.md) |
| Mesh dialling (`[[peer]]` per node, optional signed member `address`, `[[link]]` as the allowed-link policy) | `crates/node/src/config.rs` `Peer`, `NetworkConfig::dial_plan`, `validate_peers`; `crates/host/src/config.rs` (`[[peer]]`), `crates/host/src/runtime/dialer.rs`, `crates/host/src/runtime/actor.rs` `keep_crossed_dial`, `crates/host/src/process.rs` `rehash`; harness rendering `crates/harness/src/topology.rs` `Topology::peers`, `set_signed_addresses` |
| Verifying a signed config chain offline (`ircd network verify`, cservice-api's `irc.member_pins`); serving it (`GET /network-chain`, `network_chain_token`) | `crates/host/src/netverify.rs`, `crates/host/src/admin.rs` `with_tokens`; runtime test `crates/host/src/runtime/tests/network.rs`; cross-language vectors for cservice-api's Go port `crates/host/src/netverify/vectors.rs` → `crates/host/testdata/netchain/` |
| Mesh protocol versions and link reports (protocol 1: retired, refused; protocol 2: the preamble, frame kinds 1 to 13, per-neighbour since, hold-down and failing dials and the server's version string in the beacon topology; protocol 3: kind 14, the message stream positions, sent after the Hello and after a switch; negotiation per link) | `crates/node/src/frame.rs` (`ProtocolVersion`, `ProtocolRange`, `Codec`, `FrameDecoder`, `LinkReport`), `crates/node/src/mesh.rs` (`LinkKnown::wants_topology`, `MeshBook::record`/`own_topology`), `crates/node/src/node/link_ctl.rs` (`link_reports`, `Input::DialFailed`), `crates/host/src/runtime/dialer.rs` (`notify_dial`); tests `node/tests/protocol.rs`, `node/tests/link_reports.rs`, `node/tests/versions.rs`, `node/tests/msg_positions.rs`, sim `mixed_protocols.rs`, sim `run_seeds_converge_in_a_mixed_protocol_mesh`; map `crates/admin/src/links.rs` |
| In-band protocol renegotiation after a hot upgrade (frame kind 13: offer, accept, the switch at a frame boundary, crossing offers, bounded retries) | `crates/node/src/node/renegotiation.rs` (`Renegotiation`, `offer_higher_protocols`, `on_protocol_frame`), `crates/node/src/frame.rs` (`ProtocolFrame`, `FrameDecoder::expect_switch`), the test-only next protocol (`ProtocolVersion::TEST_NEXT`, feature `test-protocol`); tests `node/tests/renegotiation.rs`, frame tests `protocol_frame_body_bytes`, `a_switching_decoder_moves_at_the_first_frame_of_the_new_version`, `crates/sim/tests/mixed_protocols.rs` (`World::handover_to`) |
| Admin HTTP API | `crates/host/src/admin.rs` |
| Network config editor of `ircu3-admin` (drafts per user with undo, edits through the `network.toml` parser, free-text paste, three-way rebase, sign and apply with `If-Match`, outcome from the chain, history diff/export) | `crates/admin/src/netedit.rs` (+ `netedit/tests.rs`), `src/draft.rs`, `src/api/network.rs` (+ `network/tests.rs`, stub hub), `src/hub.rs`; pages `assets/js/editor.js`, `forms.js`, `linkgraph.js`, `history.js`, `diffview.js`, `assets/editor.css`; live nodes `crates/admin/tests/live_config.rs` |
| Prometheus metrics (`[metrics]`, `GET /metrics`: own listener or on the admin API; text exposition, the families) | `crates/host/src/metrics.rs` (tests `metrics/tests.rs`), `config.rs` `check_metrics`, wiring in `process.rs`; HTTP tests in `admin.rs`, live node `crates/host/src/runtime/tests/network.rs` `the_metrics_endpoint_serves_a_running_node`, across a hot reload `crates/ircd/tests/upgrade.rs` |
| Multi-server tests | `crates/sim/tests/` (e.g. `opers.rs`, `whowas.rs`, `messages.rs`, `ircu_parity.rs`, `chanmodes.rs`, `umodes.rs`), `crates/scenarios/tests/` (`parity.rs`: the end-to-end session) |
| P10 border protocol (ircu2 `numnicks.c`, `parse.c` `parse_server`, `m_*.c` `ms_*`, `channel.c` `send_channel_modes`, `s_serv.c` `server_estab`) | `crates/p10/src/base64.rs` (numerics, `iptobase64`), `tokens.rs` (`msg.h`), `wire.rs`, `parse.rs`, `render.rs` (`pack_burst`), `numnick.rs` (`SetLocalNumNick`), `mirror.rs` (the peer's view, receive semantics; its TS and nick collision rules are core's `p10::strict`), `project.rs` (`project`, `Foreign` for `State::p10`), `diff.rs` (`burst`, `diff`, `Hints`), `translate.rs` (`Translator`, emits core's `p10::P10Op`); end-to-end tests (translate, core apply, project, diff) `crates/p10/tests/border.rs`; [design](design/p10-border.md) |
| P10 border links, `ircu3-gateway`: `[[p10_link]]`/`p10_listen` (refused by the ircd; `config.rs` `check_profile_keys`, `check_member_role`), dial/accept, pinned TLS, line framing, SendQ, ping timeout, backoff, handover of P10 links; the runtime-to-server interface (`P10Input`/`P10Output`) | `crates/gateway`, `crates/host/src/launch.rs` `Profile`, `crates/host/src/config/p10.rs`, `crates/host/src/runtime/p10.rs` (`p10_gate`, `p10_dial_loop`, `p10_accept_loop`, `pump_p10`), `crates/host/src/tls/p10.rs` (`P10Tls`), `crates/host/src/handover/state.rs` `P10LinkRecord`; `crates/irc/src/p10link.rs` (interface); tests `crates/host/src/runtime/tests/p10.rs` (fake P10 server over loopback), `crates/gateway/tests/upgrade.rs` (`ircu3-gateway upgrade` with a linked P10 server) |
| P10 border in the simulator: `SimP10Peer` (a scripted ircu2 tree on `ircu3_p10::mirror::Mirror`: handshake, burst, EB/EA, PING, collision KILLs, Net Rider kicks, MODE/KICK/CREATE bounces, generated traffic), the P10 oracle (`P10View`, `p10_failures`), the host side of the link (`World::attach_p10_peer`, `with_p10_peer`, `p10_set_enabled`; dial gate, latency, handover), `mesh_failures` | `crates/sim/src/p10peer.rs`, `crates/sim/src/world/p10.rs`, `crates/sim/src/lib.rs` `mesh_failures`; suites `crates/sim/tests/p10.rs` |
| P10 border glue (ircu2 `completed_connection`, `mr_server`, `server_estab`, `ms_ping`, `m_endburst.c`): handshake (PASS/SERVER, J10/J11), burst and EB/EA, PING/PONG, inbound translation and `P10Ops` batches, backpressure, the outbound in log order (`p10_step_pass`: one scoped diff per event, `border/steps.rs`, `ircu3_p10::scope`; net passes coalesced: `p10_coalesce_window_ns`, early sweep `p10_early_wake`) and message relay, server-sourced messages and `$mask` (`TAG_P10_SERVER`, `TAG_MASK`; delivered by `server/delivery.rs` `queue_delivery`/`deliver_masked`), remote queries both ways (`p10_query`, `p10_query_out`, `p10_numeric`, `p10_server_query`; `RemoteRequest::P10` in `remote.rs`, `Hunted::P10` in `commands/common.rs`), the protocol violation counter (`p10_violation`), link loss, the handover state | `crates/irc/src/server/border.rs`; services' user OPMODE shown to clients (`server/oper.rs` `sync_p10_opmodes`); P10 users in WHOIS/WHO (`Server::user_server`), `nick@server` to P10 services (`Server::find_message_target`, `commands/relay.rs`; node `MsgTarget::Directed`, rendered `P <nick@server>` by `border.rs` `relay`), LINKS/MAP (`commands/servers.rs` `p10_tree`), `hunt_server` to the border (`commands/common.rs`), client hints from `P10Ops` (`diff.rs` `Hints::add_p10`), P10 KILLs (`server/oper.rs` `applied_kills`), junction/break notices (`server/notices.rs`); tests `crates/irc/src/server/border/tests.rs` (the gateway's `Server` with a real hub holding the clients) |
| The gateway takes no clients ([design](design/p10-border.md#the-gateway-takes-no-clients)): `Server::is_gateway`/`takes_clients` (clients closed in `server/flood.rs` `client_open`); the border's notices for every server's operators (`Server::snotice_network`, `TAG_SNOTICE`, received by `server/notices.rs` `network_snotice` from `server/delivery.rs` `queue_delivery`, `ServerCounters::network_notices_dropped`); a P10 user's WHOIS with the idle time from the user's own server (`border.rs` `p10_whois`, `RemoteRequest::WhoisIdle`/`WhoisIdleReply` in `remote.rs`, answered in `server/remote.rs` `whois_idle`, `commands/whois.rs` `remote_report_with`) | `crates/irc/src/server/border.rs`, `crates/irc/src/server/notices.rs`, `crates/irc/src/server/remote.rs`; tests `crates/irc/src/server/border/tests.rs`, `crates/sim/tests/p10.rs` (`gateway_and_hubs`) |
| P10 gateway in the test harness: gateway members linked to every hub (`Topology::set_gateways`, `GatewaySetup`, the `[p10]` table in `network.toml` and `NetworkAdmin::config`), `[sasl] backend = "p10"` (`set_sasl_p10`), the published `p10_listen` port (`docker.rs` `p10_host_port`, `DockerCluster::p10_addr`), `irc_up`'s `IRCU3_GATEWAY`/`IRCU3_SASL` and its files for GNUWorld (`gateway_link.rs`), a scripted P10 server (`p10_peer.rs`) | `crates/harness/src/topology.rs`, `crates/harness/src/gateway_link.rs`, `crates/harness/src/p10_peer.rs`, `crates/harness/src/bin/irc_up.rs`; scenario `crates/scenarios/tests/gateway.rs` (`IRCU3_TOPOLOGY=gateway`); GNUWorld `contrib/gnuworld-link/scripts/harness-link.sh` |
| P10 compatibility gate (`[p10] network_features`, `network_time`: ircu2's `FEATURE NETWORK_FEATURES`/`NETWORK_TIME`) | `crates/core/src/p10.rs` `P10Config`; `crates/p10/src/lib.rs` `NetworkFeatures`, `diff.rs` `burst_with`/`diff_with` (`nick_msg`, the `ACCOUNT` update); `crates/irc/src/server/border.rs` (read from the applied config); tests `crates/p10/src/diff/tests.rs`, `crates/irc/src/server/border/tests.rs` |
| ircu2 cross-check | `just ircu2-diff`: `crates/harness/src/parity_diff.rs` (script, normalization), `crates/harness/src/bin/ircu2_diff.rs`, `contrib/ircu2-diff/ircd.conf` |

## Where things live

The three largest modules are split by concern. Each parent file says in its module docs what stayed and where the rest
went.

### Core apply (`crates/core/src/`)

`apply.rs` is the dispatcher: the generation fence, the rules-version gates, membership and the owner's-server check,
then one arm per `Payload` variant. The rules live by event family. Unit tests are in `apply/tests.rs`; the
convergence, merge and per-family property tests in `crates/core/tests/`.

| File | Events |
| --- | --- |
| `apply_nick.rs` | `UserConnect`, `UserRegister`, `NickChange`, `UserQuit`: users, the nick index and IRCu's nick-collision rule (`claim_nick`, also for P10 `NICK`s), the kills recorded in `State::nick_kills` |
| `apply_split.rs` | `Partition`, `Merge`, `ServerRestarted` |
| `apply_netconfig.rs` | `NetworkConfig`, the `Exclude` fence |
| `apply_channel.rs` | channel events, `UserAway`, `UserMode` |
| `apply_hydra.rs`, `apply_resume.rs` | Hydra and resume |
| `apply_user.rs`, `apply_oper.rs`, `apply_ban.rs` | `UserIntroduce`, `UserAccount`, `UserSilence`; `UserKill`, `OperMode`, `ClearMode`; `GlineSet`, `JupeSet` |
| `apply_p10.rs` | `P10Ops` (the P10 border's ops with IRCu's strict TS rules, `p10::strict`), and the hooks that drop the P10 side in `Partition`, `ServerRestarted` and `NetworkConfig` |

### Node (`crates/node/src/node.rs`, `crates/node/src/node/`)

`node.rs` holds the `Node` struct, `new`, the `handle` dispatch of every `Input` and the accessors. The rest of
`impl Node` is in `node/`, one concern per file; the logic they drive is in the crate's top-level modules
(`delivery.rs`, `liveness.rs`, `ack.rs`, `buffer.rs`, `rebase.rs`, `restart.rs`, `rules_gate.rs`, `split.rs`, …).

| File | What |
| --- | --- |
| `links.rs` | link up, bytes and frame dispatch, `Hello` and its updates, the join after a restart, replay requests, `send`/`broadcast`/`close` |
| `events.rs` | incoming events: plausibility and incarnation checks, re-acks, ingest into the log |
| `beacons.rs` | digests and beacons received and relayed, the digests, topology and state digest sent |
| `acks.rs` | peer acks and confirm timeouts, idle links, the replay-buffer limit, compaction |
| `tick.rs` | the beacon tick and `wake` |
| `inject.rs` | `InjectOp` validation, `inject_payload`, event creation |
| `activation.rs` | rules gate wiring: activation, the halt on an unknown rules version |
| `rebuild.rs` | Readmits, restart events, missing-event wants, snapshot adoption, the history rebuild |
| `introspect.rs` | `snapshot`, `audit`, the counters |
| `heal.rs` | splits: Partition emission, offers, the Merge, blob transfer |
| `network.rs` | proposing and following the signed network config |
| `visibility.rs` | the visible set, majority, `settling` |
| `messages.rs`, `query.rs`, `link_ctl.rs` | flooded client messages, remote queries, `CONNECT`/`SQUIT`, flap damping, the link reports (holds, failing dials, since when) |
| `hydra.rs`, `resume.rs`, `parity.rs` | Hydra, resume and parity inject ops |
| `p10.rs` | the P10 border's `InjectOp::P10Ops` (border check, batch caps, `P10Refusal`), its backlog (`p10_backlog`, `p10_backpressure`) and applied mark (`p10_unapplied`), `p10_gateway`/`is_p10_gateway`, the link gate (`p10_may_link`, `P10LinkGate`: gateway, hub lease, handoff fence) |

Unit tests: the harness (`Mesh`, helpers) and the link and flooding tests in `node/tests.rs`, the rest in
`node/tests/<area>.rs`.

### Server runtime (`crates/host/src/runtime.rs`, `crates/host/src/runtime/`)

`runtime.rs` holds the shared types (limits, `Command`, the actor's state), `Setup` and `Runtime` (start, assembly,
shutdown); its module docs describe the task model.

| File | What |
| --- | --- |
| `actor.rs` | the actor loop: commands in, server outputs carried out; `LinkEntry`; crossed-dial resolution (the lower id's dial wins) |
| `tasks.rs` | the actor's SASL, DNS/ident, `WEBIRC` and `OPER` tasks and their cancellation |
| `handle.rs` | `RuntimeHandle` (admin API, tests) and its result types |
| `link.rs` | mesh link tasks and the mesh acceptor (which also answers a bootstrapping member's chain request) |
| `dialer.rs` | dial targets (`[[peer]]` x the network's links), `Backoff`, the dial loops and their supervisor (skip a linked peer; follow `REHASH`) |
| `transport.rs` | the `Transport` trait (TLS in `crates/host/src/tls.rs`), `PlainTcp` for tests |
| `clock.rs` | `Clock`, `Timers`, `unix_ms`, `hydra_seed` |
| `client.rs` | client listeners, accept and the client tasks; `client/preamble.rs`: PROXY header, TLS and WebSocket upgrade before the actor |
| `pump.rs`, `stream.rs` | the byte pump shared by link and client tasks (with the flood throttle's read gate), `ConnStream` |
| `handover.rs` | freeze, thaw, export and adopt (hot reload) |
| `p10.rs` | the P10 border's links: gate (the border), dial loop and acceptor (one link at a time), the P10 pump (framing, ping timeout), SendQ, the actor's `P10Input`/`P10Output` handling |

Tests: `runtime/tests.rs` (unit and mesh), `runtime/tests/{clients,network,peers,p10}.rs`, `runtime/p10/tests.rs`,
`runtime/handover/tests.rs`.

## Design documents

- [docs/ircu-differences.md](ircu-differences.md): where ircu3 deliberately differs from ircu2, and the opt-in extras
- [docs/mesh-protocol.md](mesh-protocol.md): the mesh protocol and design, start to finish
- [docs/known-issues.md](known-issues.md): understood bugs that are not fixed yet
- [docs/roadmap.md](roadmap.md): what is planned after the first release
- [docs/testing.md](testing.md): seeds, environment variables, writing scenarios
- [docs/design/split-semantics.md](design/split-semantics.md): netsplits, merge and soft splits
- [docs/design/hot-reload.md](design/hot-reload.md): hot reload
- [docs/design/seed-bootstrap.md](design/seed-bootstrap.md): joining from a seed instead of a copied `network.toml`
- [docs/design/hydra.md](design/hydra.md): Hydra redundant connections
- [docs/design/resume.md](design/resume.md): resume after Hydra
- [docs/design/policy-api.md](design/policy-api.md): the policy service (the SASL backend that replaces iauth)
- [docs/design/p10-border.md](design/p10-border.md): the P10 border to ircu2 and GNUWorld
- [docs/design/service-members.md](design/service-members.md): services as zero-vote mesh members
