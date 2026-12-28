# Service members

An IRC service (a channel service such as X, an operator service such as ccontrol, a drone scanner, a channel fixer)
joins an ircu3 network as a **service member**: a full node of the mesh with no votes and scoped authority from the
signed network config. It links the ircu3 crates (`ircu3-service`, §9), keeps its own database, publishes what is
policy as replicated state (accounts, G-lines, channel modes), sends its acts as events, and reads the network state
locally.

## 1. What a service member is

- **A member of role `service`** (`NetRole::Service`), with **zero votes**, **no mesh address** (nobody dials a
  service; it dials its hubs) and **no client address**. Its links (`[[link]]`) name hubs only. It is never the P10
  border.
- **A full replica.** It runs the same `Node` and the same `ircu3_irc::server::Server` as every server: it receives
  the log, applies it with the same `apply`, acks, relays and serves replays like a zero-vote leaf.
- **It takes no clients**: a client connection on a service member is closed at once, the ircd refuses to start as
  one (a `node.toml` naming a service member does not load), it is never suggested to Hydra clients (`HYDRA SERVERS`
  advice) and no session resumes on it.
- **Opt-in.** Without service members in the signed config nothing changes: configs keep their bytes and signatures,
  and no code path takes another branch.
- **One member, any number of modules.** A process may host several modules (a channel service and a channel fixer
  together) as one member; the grant is the union of what they need, and the process enforces per-module subsets
  itself. Nothing in the protocol or the API assumes one module per member.

## 2. The grant: `[[service]]`

`NetConfig::services` (`crates/core/src/service.rs`, `ServiceGrant`): one grant per service member, sorted by member
name, the last field of the config's canonical encoding (`netconfig/codec.rs`: every field in order, always
present). Other verifiers of the chain (cservice-api's Go port) encode the same fields; the netchain vectors
`services*.json` cover them.

```toml
[[member]]
name = "x.undernet.org"
id = 900
role = "service"          # votes 0; no address, no client_address
cert_sha256 = "…"

[[link]]
a = "x.undernet.org"
b = "hub1.undernet.org"   # hubs only

[[service]]
member = "x.undernet.org"
scopes = ["pseudo", "channel.mode", "channel.register", "channel.kick", "channel.topic", "account.set",
          "query.answer", "sasl.answer"]
nicks = ["X"]             # globs (`*`, `?`), compared casefolded; ["*"] = any nick; default none
max_pseudo_users = 4      # default 4, 1..=4096
umodes = "ik"             # letters of "oiwdkgRxIc" its pseudo-users may carry; default none; "o" shows them as
                          # operators, with no privilege; +z is no letter (below)
gline_max_ms = 0          # longest G-line from the event's stamp; 0 = GLINE_MAX_EXPIRE (7 days, ircu2's limit)
oper_classes = ["oper", "admin"]  # the classes its user OPMODE +o may grant, the first the default; on rules 1
                                  # required (not empty) with user.opmode; default none
```

`NetConfig::check_at` (`service::check_all`, at the rules version of the state applying the config) refuses: a
service member with votes, an address or a client address, or
without exactly one grant; a grant for a member that is not a service; grants not sorted by unique member; a service
linked to a member that is not a hub; a service as P10 border; a bad nick pattern, `umodes` letter or
`max_pseudo_users`; an `oper_classes` entry that names no class of the config's `oper_classes`, a class listed
twice, more than 32 entries, or, below rules 2 (`rules::OPMODE_WITHOUT_CLASS_RULES`), the `user.opmode` scope with
an empty list (`service with the user.opmode scope has no oper_classes`). From rules 2 such a grant is valid: its
`HideHost` and `Deoper` apply as with classes, and its `Oper` finds no class to give and is refused (`OperClass`).
Scope names are strings in TOML and JSON (an unknown one is refused) and append-only bits in the
binary encoding.

### Scopes and the events they authorise

A pseudo-user acting as an ordinary user under IRCu's rules needs **no scope** (join, part, invite, away, SILENCE,
realname, quit; `MODE`/`KICK`/`TOPIC` as a channel operator it really is). A scope is authority beyond that.

A pseudo-user's SILENCE list has no entry or length cap from rules 3 (`rules::SERVICE_SILENCE_UNCAPPED_RULES`,
unreleased): `UserSilence` keeps every change that applies (`silence::update_remote`), past `MAXSILES` (25) entries
and the byte budget, as ircu2's `forward_silences` checks those limits only for its own users (`m_silence.c`
128-170) and so never for a services server's. A service can thus silence many flooders at once; the silence is
enforced at each flooder's own server, which drops its messages to the pseudo-user. Below rules 3 the list is capped
as every user's.

A channel a pseudo-user creates by joining it gives it ops, as a services server's `CREATE` does over P10 (ircu2
`m_create.c`: the creator joins as a channel operator).

| Scope | What it allows | Payload | Notes |
|---|---|---|---|
| `pseudo` | introduce and rename its own pseudo-users | `UserIntroduce`, `NickChange` | within `nicks`, `max_pseudo_users`, `umodes`; an account at introduction also needs `account.set` |
| `channel.mode` | `MODE` without being a channel operator | `ChannelMode` (pseudo-user), `ServiceAct::Mode` (server) | forced, as `OPMODE` |
| `channel.opmode` | `OPMODE` | `OperMode`, `ServiceAct::OpMode` | |
| `channel.clearmode` | `CLEARMODE` | `ClearMode`, `ServiceAct::ClearMode` | |
| `channel.kick` | `KICK` without op | `ChannelKick`, `ServiceAct::Kick` | a channel service (`+k`) is still never kicked, as in ircu2's `m_kick` |
| `channel.topic` | `TOPIC` without being a member or op | `ChannelTopic`, `ServiceAct::Topic` | |
| `channel.invite` | `INVITE` without being a member or op | `ChannelInvite`, `ServiceAct::Invite` | the target may then join past `+i` |
| `channel.register` | `+R` (`ChanFlag::Registered`) | in a forced mode | together with the mode scope used |
| `account.set` | the account of **any** user | `UserAccount` | ircu2's `AC`: set once, never renamed; the same name brings an id, flags are replaced |
| `user.mode` | user modes of a user it does not own | `UserMode` | never an operator grant |
| `user.opmode` | a user `OPMODE`: `+o`, `-o`, `+x` | `ServiceAct::UserOpMode` | `+o` grants one of the grant's `oper_classes`; mesh users only, never its own pseudo-users |
| `user.kill` | `KILL` | `UserKill`, `ServiceAct::Kill` | not a `+k` user, not another service's pseudo-user |
| `gline` | `GLINE` (and BADCHAN) | `GlineSet`, `ServiceAct::Gline` | expiry at most `gline_max_ms` after the event's stamp |
| `jupe` | `JUPE` | `JupeSet`, `ServiceAct::Jupe` | a mesh member is never juped; deactivating a server without a live jupe changes nothing |
| `broadcast` | a notice to every user (`$*`) | message | checked by every receiver |
| `wallops` | `WALLOPS` from a pseudo-user or the server | message | checked by every receiver |
| `server.notice` | `NOTICE`/`PRIVMSG` to a user or a channel from the server's name | message | checked by every receiver |
| `query.answer` | answer registration checks naming it | directed query | checked by the asking server |
| `sasl.answer` | answer SASL exchanges sent to it | directed query | checked by the asking server |
| `sline` | the spam filter: set S-lines, answer held messages | `ServiceAct::Sline`, directed query | at most one member holds it; S-lines need the `[sline]` table |
| `channel.join` | `JOIN` of an existing channel without its join checks | `ChannelJoin` | bans, `+i`, `+k`, `+l`, `+r` and `+Z` are skipped, as ircu2's `ms_join` never checks a services server's `JOIN`; the channel name and BADCHAN are still checked; decided at apply against the grant at the event's position |
| `channel.burst` | a burst join of a pseudo-user, with op/voice and modes | `ServiceAct::BurstJoin` (pseudo-user only) | one member of an ircu2 `BURST` at the channel's TS (below); `+R` in its modes also `channel.register` |
| `channel.burst.ts` | a burst join with a TS older than the channel's | `ServiceAct::BurstJoin` | with `channel.burst`; wipes the channel's modes, bans, topic and every member's op and voice first, as an older `BURST` |
| `query.xquery` | send an `XQUERY` to a P10 server or another service member (§6) | directed query | checked by the asking member, the P10 border and the member asked; answering needs no scope |
| `account.lookup` | look up an account's name and id in the network's policy backend (§6) | directed query | checked by the asking member and the member whose backend answers |
| `channel.ts` | a channel `MODE` or `OPMODE` carrying the channel's timestamp | `ServiceAct::ModeTs`, `ServiceAct::OpModeTs` | with the mode scope used; rules 2; an older TS becomes the channel's, nothing is wiped (below) |
| `user.tls.fingerprint` | read the users' TLS client certificate fingerprints | `ServiceCore::tls_fingerprint` | nothing to apply: the member reads its replica; clients never see a fingerprint (below) |

**Acting as a pseudo-user or as the server.** An act may be authored by one of the service's pseudo-users (the
event's `session`), whose nick is then the setter IRCu shows (a G-line's, a ban's, a topic's), or by the service's
**server**, with no pseudo-user (`Payload::ServiceAct`, no session), as uworld and GNUWorld's `mod.ccontrol` act over
P10. The server-sourced acts (`ServiceAct`, variant order append-only):

| Act | Scope | Fields | Apply |
|---|---|---|---|
| `Mode` | `channel.mode` (`+R` also `channel.register`) | `channel`, `changes` | a forced `MODE` |
| `OpMode` | `channel.opmode` (`+R` also `channel.register`) | `channel`, `changes` | a forced `OPMODE` |
| `ClearMode` | `channel.clearmode` | `channel`, `modes` | `CLEARMODE` |
| `Kill` | `user.kill` | `target`, `reason` | the target quits; never a `+k` user or another service's pseudo-user |
| `Gline` | `gline` | `mask`, `reason`, `expire_ms`, `lifetime_ms`, `active` | `GlineSet`'s rules for every mask form (`user@host`, `user@ip/bits`, `$R<realname>`, `#channel`); `active: None` modifies, `Some(false)` deactivates (the only removal: a global G-line is never destroyed, as in ircu2) |
| `Jupe` | `jupe` | `server`, `reason`, `expire_ms`, `active` | `JupeSet`'s rules; a deactivation keeps the reason and expiry; deactivating a server without a live jupe changes nothing |
| `Kick` | `channel.kick` | `channel`, `target`, `reason` | the member leaves; never a `+k` user |
| `Topic` | `channel.topic` | `channel`, `text` | the topic (empty clears it) |
| `Invite` | `channel.invite` | `channel`, `target` | the invite list of an existing channel; with a pseudo-user (`by`) only: a server's invite is refused when submitted, as ircu2's `ms_invite` refuses one |
| `Sline` | `sline` | `pattern`, `active`, `expire`, `types` | an S-line (ircu2's `SL`), ordered by the act's stamp |
| `UserOpMode` | `user.opmode` | `target`, `mode` (`Oper`, `Deoper`, `HideHost`), `class` (with `Oper` only; `None`: the grant's default) | ircu2's `OPMODE <nick> +o\|-o\|+x` (`ms_opmode`), applied as a uworld server's `OM` over P10 (below) |
| `BurstJoin` | `channel.burst` (an older TS also `channel.burst.ts`; `+R` also `channel.register`) | `channel`, `ts` (`None`: the channel's, or now for a new one), `modes` (the channel modes to add), `op`, `voice` | with a pseudo-user (`by`) only, refused without one when submitted and at apply; the pseudo-user joins as one member of an ircu2 `BURST` (below) |
| `ModeTs` | `channel.mode` and `channel.ts` (`+R` also `channel.register`); rules 2 | `channel`, `changes`, `ts` | `Mode` with the channel timestamp (below) |
| `OpModeTs` | `channel.opmode` and `channel.ts` (`+R` also `channel.register`); rules 2 | `channel`, `changes`, `ts` | `OpMode` with the channel timestamp |

**Channel timestamps on a `MODE`** (`ModeTs`/`OpModeTs`, scope `channel.ts`, rules 2: GNUWorld's
`xServer::Mode(chan, "+R", channelTS)`, `mod.cservice/cservice.cc`, which sets a channel's modes with its registered
TS without joining). `ts` is in Unix seconds and applies as a P10 server's `MODE` timestamp (ircu2 `channel.c`
3515-3552, core's `strict::mode_ts`), compared with the channel's TS in whole seconds:

- **Older**: the channel takes it and the changes apply. Nothing is wiped (unlike an older `BURST` or burst join):
  modes, bans, topic and every member's op and voice stay. Clients see only the `MODE`.
- **Equal** (in seconds, whatever the milliseconds of the mesh's own stamp): the changes apply.
- **Newer**: the act is refused (`service: channel timestamp newer than the channel's`), deterministically at apply
  and already when submitted, as ircu2 bounces a desynced server's `MODE` (3527-3550).
- 0: no timestamp, as `Mode` (and no `channel.ts` needed).

The acts are rules version 2's (`rules::MODE_TS_RULES`): on rules 1 they are refused whatever `ts` (`service: needs
rules version 2`), so no event of a variant an older build cannot read is ever created there. Over P10 the older TS
goes out as a `MODE` with it (p10-border.md), which wipes nothing on the P10 side either.

**TLS fingerprints** (rules 2, `rules::TLS_FINGERPRINT_RULES`). The state holds the SHA-256 of each user's TLS
client certificate as ircu2 keeps it (`cli_tls_fingerprint`: 64 lowercase hex digits, no separators) in
`State::tls_fingerprints`, beside the users: for a mesh user from the `UserTlsFingerprint` its server sends just
before the introduction (in that server's order, so no state has the user without it), for a P10 user from the
fingerprint after `+z` in its `N` line (`P10Op::TlsFingerprint`, in the same batch), and after a resume or a Hydra
promotion the new connection's (`UserTlsFingerprint` again, only when it differs). Clients never see it, and the
admin API's JSON leaves it out. Users introduced before the network activated rules 2 have none until a resume or
promotion records one. A pseudo-user has no client certificate: an introduction claiming one is refused (`service:
not a service payload`).

**Who can read them.** A service member is a full replica: whatever its grant, its state and the events it receives
hold every user's fingerprint. `ServiceCore::tls_fingerprint`, which needs `user.tls.fingerprint`, is the only place
the scope is checked; a service that reads `ServiceCore::state` or the events directly sees every fingerprint. The
scope is the contract a service's code keeps, not a protection against it (every hub holds them as well).

**Burst joins** (`BurstJoin`, GNUWorld's `xServer::JoinChannel`, `src/server.cc`). A GNUWorld client joins a
channel through its server's `BURST` while that server bursts, and later with its own `J` and a `+o` from its server;
either way it may join an existing channel opped, at the channel's TS (GNUWorld never bursts a newer TS than the
channel's: it takes the channel's). Every node applies the act as one member of an ircu2 `BURST` (`m_burst.c`
`ms_burst`, core's `strict::burst`):

- **No such channel**: created at `ts` (`None`: the event's time) with exactly `modes`, the pseudo-user joined with
  `op`/`voice` (as ircu2 creates a channel from a `BURST`).
- **The channel exists, `ts` `None` or not older**: the channel's TS is kept, the pseudo-user joins with
  `op`/`voice` (already a member: the status is added), `modes` are added as an equal-TS `BURST` adds them (flags
  or'ed, the smaller key and limit, `+s` drops `+p`). Nobody else's status changes.
- **`ts` older than the channel's** (`channel.burst.ts`): as an older `BURST` (`m_burst.c` 281-360) and GNUWorld's
  `removeAllChanModes`, the channel's modes, key, limit, bans, ban exceptions, topic and every member's op and voice
  are wiped, the channel takes `ts`, then the pseudo-user joins with its status and `modes` are set. As with ircu2's
  older `BURST` (`m_burst.c` 290-321), when `modes` has `+i`, `+k` with a key other than the channel's, `+r` or `+Z`,
  the members it would not have let in are kicked as Net Riders first (`+k`: all; `+i`: all but operators; `+r`: those
  without an account; `+Z`: those not on TLS). Each ircu2 server kicks only its own users, so the mesh kicks the mesh's
  members and the P10 side's servers kick theirs when the `BURST` reaches them; the pseudo-user itself is never one.

Clients see what an ircu2 client sees of a netjoin member: the `JOIN`, then a server `MODE` with the status and modes
(for the wipe, first the server `MODE` removing the others' op and voice); a Net Rider is a server `KICK #chan <nick>
:Net Rider` (`m_burst.c` 316-317). Over P10 (p10-border.md): while the service's server is still in its netjoin
(introduced, before its `EB`), the membership is part of that server's `BURST`; afterwards the pseudo-user's `J` (or
`C` for a channel the P10 side lacks) and `<service server> M #chan +o <pseudo> <ts>`, as GNUWorld sends them
(`server.cc` 1478-1497); an older TS goes as a `BURST` from the service's server, which ircu2 takes outside a net
burst and applies with its TS rules, kicking the P10 side's riders with their servers' `K :Net Rider`; each mesh rider
goes to the P10 side as its own server's `K #chan <rider> :Net Rider`, as an ircu2 server tells the network of its own.
Neither side kicks the other's users, so nobody is kicked twice.

**Operator grants by a service** (`UserOpMode`, GNUWorld `mod.ccontrol`'s remote oper). ircu2's user `OPMODE` is
the only way a server makes a user an operator, and the act applies it exactly as the P10 border applies a uworld
server's `OM` (the same apply code, `apply_user::user_opmode`), with a class of the grant's `oper_classes` where the
border uses `[p10] oper_class`:

- **Classes per act.** A service gives different classes to different users (GNUWorld's `mod.ccontrol` opers by
  level: OPER, ADMIN, SMT, CODER, each its own class). The grant lists the classes it may give, the first the
  default; the act names one (`class: Some(..)`) or none (`None`: the default). A class the list does not hold is
  refused (`OperClass`) when the service submits the act and again at apply; so is every `Oper` of a grant with an
  empty list (rules 2), which may only set `+x` and remove `+o`.
- `Oper` makes a user who is no operator an operator of that class: the replicated grant is
  `OperGrant::ServiceMember { class, by }`, `by` the service member. It is state, so it holds network-wide wherever
  the user is connected (a Hydra session included); the privileges and scope are the class's, resolved live; `WHOIS`
  shows `313` as for any operator. Only this act creates such a grant: a `UserMode` event carrying one is refused.
- **Re-class.** An `Oper` of the same service member for a user holding a grant `by` that member replaces its class
  (a level change). A user whose grant came from elsewhere (an `OPER` grant, another service's, an account
  backend's) keeps it; `Oper` then changes nothing. The user sees no message at a re-class; its privileges follow the
  new class at once.
- `Deoper` removes any operator grant, whatever its source, as ircu2's `-o` does, and changes nothing for a user
  who is no operator (ircu2: `IsOper(dptr)`); the act is still confirmed.
- `HideHost` sets `+x` on a user with an account (ircu2: `IsAccount(dptr) && !HasHiddenHost(dptr)`), nothing
  otherwise.
- The grant is never removed by the ircd: not at logout, not at an account change; the service sends `Deoper` when
  it should end. It ends with the user (`QUIT`, `KILL`) and when the user sets `MODE <nick> -o`, as in ircu2.
- The user's server shows the change as ircu2's `ms_opmode` does to its own client (`make_oper`): the `MODE` change
  (`+o` with `+wsg` and the operator notice mask), `381` and the class notice, and operators see `… is now operator`;
  `+x` is `MODE <nick> :+x`; `-o` is `:<server> MODE <nick> :-o`.
- Refused (`Refusal`, apply changes nothing): without `user.opmode` (`Scope`); a P10 user (`P10User`: the P10 side's
  operators are its own servers'); one of the service's own pseudo-users (`OwnPseudoUser`: they carry the grant's
  `umodes`, `o` among them for a shown operator); `Oper` naming a class the grant's `oper_classes` does not list, or giving one the applied config does
  not define (`OperClass`; the config check makes the latter unreachable for a signed config); a `class` with
  `Deoper` or `HideHost` (`Malformed`). A target that is gone changes nothing. Another service's
  pseudo-user is an ordinary target.

An account (`UserAccount`) and another user's modes (`UserMode` with a session it does not own) are server acts by
nature: they name only their target. The server's client-facing name is the setter recorded (a ban's, a G-line's, a
jupe's, a topic's, an S-line's). Clients see a server source as IRCu shows one: `:<server> KILL <nick> :<server>
(<reason>)` to the victim and `Killed (<server> (<reason>))` to the others, `:<server> KICK #c <nick> :<reason>`,
`:<server> TOPIC #c :<text>`, `:<server> MODE …`, with the hidden server name under `HIS_KILLWHO`, `HIS_MODEWHO` and
`HIS_BANWHO` (the default; with those off ircu3 names its own server for modes, kicks and topics, as it does for the
P10 border's server-sourced acts). A server KILL is noticed as a server's (`SNO_SERVKILL`), G-lines and jupes as set by
the server. IRCu has no server-sourced `INVITE`: the invited client sees `:<service server> INVITE <nick> :#c`, and
the act does not reach P10 users. Over the P10 border the acts are the border's server's (`KILL`, `KICK`, `MODE`,
`TOPIC`, `GL`, `JU`), as every mesh act is. `WALLOPS` and notices may come from the server too (§5).

**An act with a source pseudo-user.** `Payload::ServiceAct` carries `by: Option<SessionId>`. With `Some`, a live
pseudo-user of the acting member (else `NotOwn`), the act is checked exactly as the server's (the same scope, at
submit and again at apply, so a new config without the scope refuses it from then on) and applied and shown as that
pseudo-user's own event (`Event::presented`, `ServiceAct::as_pseudo_user`): `Mode` as its `MODE`, `OpMode` as its
`OPMODE`, `ClearMode`, `Kill` as its `KILL` (`:Nick!user@host KILL <nick> :<path> (<reason>)` to the victim,
`Killed (Nick (<reason>))` to the others), `Gline` and `Jupe` with its nick as the setter, `Kick`, `Topic` (setter
`nick!user@host`) and `Invite` from it; over P10 these come from its numnick, as GNUWorld's do. The pseudo-user needs
no operator status, and its `+o` (below) gives none: the authority is the grant's. `UserOpMode` and `Sline` have no
user form and stay the server's.

**Pseudo-users on TLS.** A pseudo-user's only connection is its service member's mesh link, mutual TLS with a
pinned key, so `+z` is true of every pseudo-user and needs no grant letter: a service introduce carries `tls` or not
(`UserIntroduce`'s `tls`, unchecked by `service::check`), and `ServiceCore` sets it by default
(`PseudoUser::tls`), so a pseudo-user is `+z` unless its service opts out. It is then a TLS user everywhere: `671`
in `WHOIS`, `z` in `WHO`, admitted to `+Z` channels, `+z` on its P10 `N` line (the fingerprint
argument `_` with `network_features`, as for a mesh user without a client certificate). As for any user, `+z` comes
only from `tls` (never from `umodes`, where `z` is an ungranted letter) and nothing clears it.

**Pseudo-users shown as operators.** A grant whose `umodes` lists `o` may introduce pseudo-users `+o`
(`UserModes::pseudo_oper`): one event per pseudo-user, so a burst of clones needs no further acts. Such a pseudo-user
is shown as an IRC operator everywhere, as IRCu shows a services clone that is `+o`: `313` in `WHOIS`, `*` in `WHO`,
counted by `LUSERS` (`252`), `+o` on its P10 `N` line. It has **no operator grant** (`User::oper` stays `None`) and
no privilege: every privilege check (`rules::oper_authority`, `KILL`, `GLINE`, the remote `WHOIS` details) treats it
as a user, and what it does for its service is the grant's scopes. Apply keeps the flag only in a service member's
`UserIntroduce`; `-o` (`UserModeChange::Deoper`, or another service's `UserOpMode` `Deoper`) clears it; it goes with
the pseudo-user (quit, the member's restart or split). A user `OPMODE` of one's own pseudo-user stays refused
(`OwnPseudoUser`).

Never a service's: client connections (`UserConnect`, `UserRegister`), the Hydra and resume payloads, `UserUpgrade`,
`UserAddress`, `UserTlsFingerprint`, `P10Ops`. Node mechanics (`Probe`, `ServerRestarted`, `ActivateRules`,
`Exclude`, `Readmit`, `NetworkConfig`, `Partition`, `Merge`, `ServerReloaded`) are a service's like any node's: it is
a full replica.

## 3. The authority check in apply

`apply` (`crates/core/src/apply.rs`, step 3b) runs `apply_service::apply` for **every event whose origin server is a
service member of the config applied at that point of the log**, after the generation fence, the rules-version gates
and membership, and before the owner's-server check (a scoped act may name a user the service does not own:
`account.set`, `user.mode`). `service::check` decides, purely and deterministically:

- otherwise the table above: `Ordinary` (applied as any node's event; the ordinary rules decide), `Forced` (applied
  in `apply_service.rs` with the scope standing in for channel-operator or operator status, IRCu's other rules kept),
  or a `Refusal` (nothing changes).

The grant is read from `State::network`, so **a config change moves the authority exactly at its position in the
log**: events before it are checked against the old grant, events after against the new one, on every node alike.
Pseudo-users that no longer fit a narrowed grant (`nicks`, `max_pseudo_users`, `umodes`) are kept and only new acts
are checked, as IRCu keeps a user already on a newly juped nick.

**Counted and reported.** The log counts every refused application (`LogCounters::service_refused`, in the node
counters; again when a rewind re-applies it). Before an event exists, the service's own node runs the same check on
it (`node/service.rs`) and refuses the submission at once (`Output::Refused`, `service: <why>`), so the service hears
why. Apply keeps the last word: an event ordered before may change what an act relied on.

## 4. Quorum, the watermark W, rules activation, splits

- **Quorum**: zero votes. A service never counts for a majority, a partition's quorum or the config gate; its absence
  suspends nothing (users, channels and service acts never consult quorum).
- **The watermark W** (`interfaces.md` §6): a service member counts **like a zero-vote leaf** while it is reachable.
  Its acks bound W like any member's, because it is a full replica that may need replays of what it has not acked. A
  dead or wedged service is handled by the buffer-limit `Exclude` exactly like a dead leaf, so it can never hold the
  mesh's buffers longer than any leaf can. Leaving it out of W would let a slow service lose history it would then
  have to fetch as a snapshot; counting it costs no more than a leaf.
- **Rules activation never waits for a service** (`node/activation.rs`, `NetworkConfig::activation_ids`): the common
  version is the minimum over the members that are not services, a service never activates a version itself and
  never counts as the lowest reachable member. A service built for an older rules version halts on the activated one
  (as any node) until it is upgraded: upgrade services before the hubs.
- **Splits**: a service is on one side. Its pseudo-users are users of its server: the side without it removes them at
  its `Partition` (an IRCu services split, as clients know it), and they return with the heal's `Merge`. A crash is a
  leaf failure: the majority side's `Partition` removes them. A **restarted service is a new incarnation**:
  `ServerRestarted` quits whatever the old one left, and the service introduces its pseudo-users again (as services
  relink in IRCu). Its replicated policy (accounts, G-lines, `+R`, bans) stays in force on both sides; acts it authored
  on its side merge by the existing rules (G-lines by `lastmod`, accounts never renamed). A **confirmation is not
  an effect**: an act made while the service was split off is confirmed once the heal's `Merge` takes it in, but an
  act on users and channels of the other side (a `KILL`, `KICK`, `TOPIC`) does not survive that merge, which keeps
  the other side's users and channels as they are there (an IRCu services split: what services did while split off
  never reached the network). A service that must be sure re-checks the state after the heal. A service whose
  member heals by adopting a snapshot gets `Ready` again and finds its pseudo-users gone with the other side's
  `Partition`; it introduces them again.

## 5. Messages

- **To pseudo-users**: delivered like messages to any remote user: the owner's node hands them up. On a service member
  the irc layer passes the ones that reach its pseudo-users to the host (`ServiceEvent::Message`): `User` and
  `Directed` targets it owns, channels one of them is in, `WALLOPS` to its `+w` users.
- **`nick@server`** (`MsgTarget::Directed`, ircu2's secure form, `relay_directed_message`): accepted when `server` is a
  service member's name (its config name or client-visible name), as it is for a P10 service server.
- **`name@server` without a pseudo-user** (stealth modules): when `server` names a service member and no pseudo-user
  `name` exists there, the sender's server sends the message to the service as a directed query
  (`RemoteRequest::Directed`: the sender's session, `nick`, `user`, `host`, account and TLS flag as of sending, `name`
  as written, the kind, text and tags). The service decides whether `name` exists: if not, the sender gets `401
  ERR_NOSUCHNICK`; if the service cannot be asked or does not answer within 10 s, `402 ERR_NOSUCHSERVER`, as ircu2
  answers for an unlinked server. A NOTICE is never answered, as ircu2 answers no NOTICE about its target. A
  pseudo-user `name` keeps the ordinary delivery above.
- **From a pseudo-user**: `ServiceInput::Send`, own pseudo-users only, within the mesh message limits. `WALLOPS` needs
  `wallops`, a notice to every user `broadcast` (sent as a `$*` masked broadcast, as the P10 border's).
- **From the server** (`ServiceInput::ServerSend`, sender `SessionId(0)`): a `NOTICE`/`PRIVMSG` to a user or a channel
  (`server.notice`), `WALLOPS` (`wallops`), a notice to every user (`broadcast`). Clients see the service's server name
  as the source (`:uworld.undernet.org NOTICE nick :…`).
- **Every receiver checks** a broadcast, a `WALLOPS` or a server message from a service against the grant in its own
  state (`server/delivery.rs`) and drops it otherwise, so a service cannot exceed its grant by sending directly.

## 6. Directed queries: registration checks and SASL

Both use the node query frames (`crates/node/src/node/query.rs`, `Input::Query`): the frame names the target member,
members relay it and only that member hands it up; the reply is accepted only from the member asked.

- **Registration checks** (iauthd-c's `iauth_xquery`, built into every server): a `[[registration.check]]` whose
  `server` names a service member is sent to it as `RemoteRequest::Iauth` (`Route::Service`, `server/regcheck.rs`) and
  acknowledged when it holds `query.answer`. Its replies come back as `RemoteRequest::IauthReply`, taken only from that
  member while its grant holds `query.answer`; `IauthDone` tells it a client left. Not reachable (the other side of a
  split, not answering, no scope): the check's `on_unreachable` decides. Checks for P10 servers keep going through the
  border.
- **SASL** (node.toml `[sasl] backend = "service"`, `service = "<member>"`): a client's exchange, collected by the
  ordinary state machine (`crates/irc/src/sasl.rs`: PLAIN's `authzid NUL authcid NUL password`, EXTERNAL's certificate
  fingerprint and authzid), goes to the member as `RemoteRequest::Sasl { request }`; the reply is a `SaslVerdict`
  (`Success { account, account_id }` or `Failure`), taken only from that member while its grant holds `sasl.answer`. A
  refused query, a timeout (10 s), a verdict that does not decode, or no such member: `904`. **It fails closed** and
  never falls back to the policy API. A login is exactly as with the policy API: `900` at registration, `903`, the
  account and its id replicated. A PLAIN response with an empty authzid is refused by the asking server itself, as
  cservice-api refuses it (GNUWorld's `doXQSASL` does too). An abort sends `RemoteRequest::SaslAbort`. Exchanges in
  flight survive a hot reload of the asking server (its pending map and the node's query frames are in the blob). Only
  PLAIN and EXTERNAL: the exchange is one request once the client's response is complete.
- **S-line verdicts** (the spam filter, scope `sline`): a message an S-line holds on its sender's server goes to the
  spam filter as `RemoteRequest::Spam` (the sender, the target, the regex captures, never the text) by the route
  registration checks take (`Server::verdict_route`), acknowledged `Sent` while the grant holds `sline`. The service
  hears `ServiceEvent::Spam` and answers `ServiceInput::SpamReply { allow }`, sent back as `RemoteRequest::SpamReply`
  (`YES`/`NO`), taken only from the member asked; `SpamDone` tells it the server stopped waiting. ircu2's failure
  semantics: no spam filter, or one that cannot be asked, delivers at once; no verdict within `hold_timeout` blocks
  (`hold_timeout_block`, the default) or delivers. There is no P10 spam filter (an `SL` from P10 is ignored and
  counted) and no cap on held messages or S-lines.
- **XQUERY/XREPLY** (ircu2's `m_xquery.c`/`m_xreply.c` between servers, scope `query.xquery` to send): a service's
  `ServiceInput::XQuery { server, routing, query }` goes as `RemoteRequest::XQuery` to the service member `server`, or,
  for a P10 server, to the P10 border (p10-border.md "Registration checks", `service:` routing), acknowledged with an
  `IauthAck`. The member asked hands it to its service as `ServiceEvent::XQuery` (only from a member holding
  `query.xquery`; answering needs no scope), which answers with `ServiceInput::XReply` lines; each goes back as
  `RemoteRequest::XReply { server, routing, text }` and reaches the asker as `ServiceEvent::XReply` with its request.
  Replies count only from the member the query went to (the border for a P10 server, which takes them only from the
  P10 server asked). A server that is not linked is refused at once (`Server not online`); `Unreachable`, a refusal or
  a timeout of the acknowledgement is `ServiceEvent::XQueryFailed`. Plain `XQUERY` has no final reply, so a query is
  open until the service ends it (`XQueryDone`, which also frees the border's token) or no line came for 10 minutes.
  The routing is the asker's word, unique among its open queries to that server. Nothing is replicated; open queries
  survive a hot reload of the asker and of the border.
- **Account lookups** (scope `account.lookup`): the policy backend (cservice-api) is a node's (`[policy]`), not a
  service member's. `ServiceInput::AccountLookup { name }` goes as `RemoteRequest::AccountLookup` to the linked members
  that are not service members, one at a time (the one whose backend answered last first, then by id); a member
  without a backend answers `NoBackend` at once and the next is asked, as after a refusal or a timeout. A member with
  one asks it (`GET <endpoint>/v1/account/{name}`, policy-api.md) and answers `Found { name, id }`, `NotFound` or
  `Unavailable`, only for a member holding `account.lookup`. With no member left the service hears `Unavailable` (`no
  policy backend reachable`), at once when none is linked. Members advertise nothing: a member of an older build does
  not decode the request and is passed over after the query's 10 s timeout.
- **Confidentiality.** Query frames are relayed hop by hop over mesh mTLS; every member on the way relays them and
  could read them. A PLAIN password sent to a service member therefore crosses the members between the asking server
  and the service (normally the asking leaf's hubs). The policy API sends it to its endpoint directly. Use the service
  backend where every member's operator may be trusted with passwords, until queries are routed to their target only.

## 7. Final history

A service follows **final** history: what is folded at or below the watermark W and can never be rewound. The log
keeps it as its base (`Log::base_state`), compacted up to W on every tick, so reading it costs nothing extra.

- `ServiceCore::final_state()` and `final_frontier()`: the base and its position (every event stamped at or below it
  is in it).
- `Event::Final { events, frontier }`: W advanced; `events` are the entries folded into the base, in order
  (`Log::compact_final`, `Output::Finalized`), as hints of what changed.
- `Event::FinalReset { frontier }`: the log was replaced as a whole (a join from a snapshot, an adoption of another
  history, a rebuild): resync from `final_state()`. A member that joins a running network from a snapshot gets one;
  one that started with the network (at genesis) starts from the empty final state and gets none.
- Live state (`state()`, the applied head) stays readable, and `Event::StateChanged` (live, rewindable) is opt-in
  (`set_live_events`).

The node produces `Finalized`/`FinalReset` only when asked (`Node::set_final_events`; the service core turns it on),
so other servers pay nothing.

## 8. Hot upgrade of a service

`ServiceCore::freeze()` serialises the whole member (the `Server` and its `Node`, with the hot-reload codec of the
ircd, `ircu3_irc::handover`) and the links it had; `Frozen::to_bytes`/`from_bytes` carry it to the new process, next to
the service's own module state; `ServiceCore::restore(frozen, node, now)` rebuilds it with the same incarnation. The
network sees the same server, so its pseudo-users do not quit.

The link sockets are not handed over yet: on restore every frozen link is reported down and the runner dials the
hubs again. A redial within the peers' reachability timeout (2 s by default) keeps the member reachable and nothing is
split off. Passing the sockets and their kTLS state (the ircd's `upgrade`: `SCM_RIGHTS`, `crates/host/src/handover`,
`crates/platform`) needs that code moved from the ircd binary into a library both can use; it is the next step.

## 9. The `ircu3-service` crate

The library a Rust service links; integration guide and example in `crates/service/README.md`.

- `ServiceCore` (sans-IO): hosts the member's `Server`. Inputs: `link_up`, `link_down`, `bytes`, `timer` (with the
  time). Calls: `submit(InjectOp)` (any event a service authors; checked against the grant at once), `introduce`,
  `quit`, `server_act` (`ServiceAct`: every act of the table in §2), `pseudo_act` (the same with a source pseudo-user), `set_account`, `set_user_modes`,
  `set_user_opmode` (`ServiceAct::UserOpMode`), `send` (from a
  pseudo-user), `send_as_server`, `reply_check`, `reply_sasl`, `reply_directed`, `reply_spam`; each returns a
  `SubmitError` (`NotReady`, `Scope`, `Refused(<the node's reason>)`) when refused locally. State: `final_state`/`final_frontier`, `state` (live), `grant`, `pseudo_users`, `find_user`,
  `tls_fingerprint` (`user.tls.fingerprint`), `linked_peers`. Hot upgrade: `freeze`, `restore`. Output:
  `take_actions` (`Send`, `Close`, `SetTimer`, `Dial`, `NetworkChanged`, `Event`).
- `Event`: `Ready`, `Final`, `FinalReset`, `StateChanged` (opt-in), `Message`, `Directed`, `Check`/`CheckDone`,
  `Sasl`/`SaslAbort`, `Spam`/`SpamDone` (the spam filter), `Accepted`/`Confirmed`/`Refused` (submissions), `Warning`.
- State a service reads includes each user's connect time (`User::connected_ms`: the stamp of its introduction, or
  the `NICK` timestamp of a P10 introduction; kept across nick changes), as GNUWorld's `iClient` connect time.
- `Runner` (tokio): links through a `Connector` (`tls::TlsConnector`: TLS 1.3 with the network config's certificate
  pins, as the ircd's mesh), timers, redials; `RunnerHandle::call` reaches the core from other tasks, `stop` returns
  it. `ServerHost` runs an ordinary member's `Server` under the same runner (tests, tools).
- `ServiceConfig`: `service.toml` (name, id, network config, certificate, key, admin key, `[[peer]]` hub addresses).
  Instead of `network_config` it takes the seed keys of `node.toml` (`network_admin_key`, `[[seed]]`,
  `network_cache`; seed-bootstrap.md), with the same defaults and errors; both forms together are refused.
  `ServiceConfig::load_or_bootstrap` fetches the signed chain from a seed when there is no cache yet and applies the
  ircd's checks (the chain verifies under the admin key, its newest config lists this member with its id and the
  certificate it presents, the seed's certificate is a member pin) and one more: the member's role is `service`. The
  verified seeds become dial addresses (`ServiceCore`'s peer addresses), and `Runner::keep_network_cache` rewrites
  the cache whenever a newer config applies, so a restart works while the seeds are down. The bootstrap code is the
  `ircu3-bootstrap` crate, shared with the ircd.

## 10. Tests

- Core (`crates/core/tests/services.rs`): grant checks and the extension's version 3 (with and without `[sline]`) in
  every format; at most one `sline` holder; pseudo-users within the grant; scoped acts applied and unscoped ones
  refused; every server-sourced act (kill, G-line of each mask form with deactivation and modification, jupe, kick,
  topic, invite, S-line, user `OPMODE`) and its refusals; the operator class of a user `OPMODE` (the default, a class
  named, a class refused, a re-class by the same member, another source's grant kept); the `oper_classes` config
  check; a `user.opmode` grant without classes (refused on rules 1; on rules 2 applied, `+x` and `-o` allowed, `+o`
  refused); the same log refused identically on two states and counted by the log; a
  config change moving the authority at its position; pseudo-users quitting at a restart and on the other side of a
  partition; the connect time kept across a nick change; a `MODE`/`OPMODE` with a channel timestamp (older taken
  without a wipe, equal in seconds, newer refused, the scope and rules 2 needed, from the server and from a
  pseudo-user). `crates/core/tests/tls_fingerprint.rs`: fingerprints kept only under rules 2 (from the
  `UserTlsFingerprint` before an introduction and after a takeover), the state's encodings on rules 1 and 2, never in
  JSON, and a merge.
- Simulator (`crates/sim/tests/services.rs`, `FakeService` in `crates/sim/src/service.rs`): pseudo-user X, its echo
  (also `X@x.simnet`), an account, a G-line, refusals, a split and heal, a crash and restart; server-sourced `OPMODE`,
  `CLEARMODE`, `NOTICE` and `WALLOPS`; `name@x.simnet` stealth routing with `401`/`402`; a registration check answered
  by the service; SASL by the service (PLAIN, EXTERNAL, failures, a reply from another member ignored, the service
  down, a hot reload of the asking server); rules activation not held back by a lagging service; the server's
  `KICK`, `TOPIC`, `INVITE`, channel `NOTICE`, `KILL`, G-line and jupe as clients see them; the spam filter setting
  an S-line and answering held messages (`YES`, `NO`, silent until the hold times out, gone); the server's user
  `OPMODE +o` of a user on another hub (`381`, `313`, a `KILL` it may then use) and `-o`.
- Simulator, `XQUERY` and account lookups: a service member's `XQUERY` of another (several reply lines, `XQueryDone`,
  the scope, a server that is no service member, the asked member gone) and of a scripted P10 services server
  through the border (`XQ` from the member's P10 server, `XR` lines back, a spoofed one dropped, unknown and split
  servers); an account lookup passed over a member without a backend to one with one (found, not found), none with a
  backend, and the scope.
- `crates/service/tests/xquery.rs`: two service members' `XQUERY`/`XREPLY` through `ServiceCore`, and the scope
  refusals of `xquery` and `account_lookup`.
- `crates/service/tests/echo.rs`: the README's echo service over an in-process mesh of two hubs, its final history,
  and a freeze and restore that keeps its pseudo-user.
- `crates/service/tests/seed.rs`: a service bootstraps from a seed (the ircd's own mesh acceptor) with no cache, then
  restarts from the cache with the seed down; a chain under another admin key, a config listing the member as a leaf
  or with another certificate, and a seed whose certificate is no member pin are refused and nothing is cached; the
  runner rewrites the cache when a newer config applies. `crates/service/src/config.rs` tests the seed keys and their
  errors.
- `ircd` (`config.rs`): the `[sasl]` backend choice and its errors; `[[service]]` for `ircd network sign`; a service
  member refused as an ircd; netchain vectors `services*.json`.

## 11. Open questions

1. **Routing queries to their target only**, so a SASL password crosses only the members on the path (§6).
2. **Multi-round SASL** (SCRAM): a challenge step in `SaslVerdict` and `RemoteRequest::Sasl`.
3. **Service-to-service messages** (a channel service asking a channel fixer for its op list): the query frames carry
   them already; a typed request and a scope are not built.
4. **Rate limits** per grant: not built; a service is trusted to pace itself.
5. **Joining past bans and keys, and moving a channel's creation stamp earlier** (a channel service's `BURST` with an
   older timestamp): no payload exists yet.
6. **Link sockets in a hot upgrade** (§8).
