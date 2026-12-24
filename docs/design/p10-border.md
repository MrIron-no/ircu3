# P10 border and services

The P10 border links an ircu3 mesh to an ircu2 (Undernet) tree and to services such as GNUWorld, which speak
the P10 server protocol. It runs in its own process, `ircu3-gateway`, as a mesh member. Without a `p10` table in the
signed network config there is no border: the feature is opt-in. This document is the design; running it is described
in [operating.md](../operating.md).

## Summary
1. **The mesh appears to P10 as a flat tree** behind the gateway's server: one P10 server per member that carries users, and one virtual server for Hydra sessions; numnicks are replicated, so a gateway handoff renumbers nobody (see "Presentation to P10").
2. **P10 users and servers are replicated in the log.** Foreign users are owned by the border node's `OriginId`, so the existing machinery (Partition, ServerRestarted, owner rule) removes them exactly as a P10 SQUIT would.
3. **Inbound:** P10 lines become `P10Ops` batches. Apply uses **strict IRCu TS rules only for these ops** (port of `ms_burst`/`ms_create`/`ms_join`/`ms_nick`).
4. **Outbound:** a per-link **P10 mirror** (a model of what the peer believes, with ircu2 semantics) is diffed against the projected mesh state, the same pattern as the client `ShownView`. Event hints supply the actors. Live changes go one at a time, in log order, each diffed over what it touched; rewinds, mesh 3-way heals, bursts and splits are diffed whole. This handles rewinds, mesh 3-way heals and bounces of refused P10 ops.
5. **One active link per P10 domain** (a tree must not get a loop). A border claims the domain with a claim and epoch in the log. A standby border takes over only under the Hydra leaf-only rule (the side holds every hub) or after `ServerRestarted`.
6. **Use cases:** services (GNUWorld links to a border) and migration from an ircu2 tree use the same machinery. One P10 domain is supported, with no transit between domains.
7. **Nick collisions follow IRCu exactly** (TS in seconds, user@IP), so the mesh and P10 always agree.
8. **SASL:** the policy API stays the primary path. An opt-in XQ `sasl:` relay through the border covers GNUWorld-only deployments and the transition.

## Goal and scope
- **(A) Migration:** an ircu3 mesh linked into an existing Undernet-style ircu2 tree. Users see one network, and ircu2 servers are retired over time.
- **(B) Services:** GNUWorld (X, ccontrol, chanfix, …) links to the ircu3 network.
- Both use the same border. **B** has a small burst focused on the U:line/services surface and stays needed after ircu2 is retired; **A** adds scale, TS wars and collisions.
- **Protocol:** announce **`J10`**. Undernet production and ircu2 `main` speak P10. GNUWorld main announces J11 but drops to P10 forms on a P10 uplink. Always send flag `6` and decode the base64 IPv6 form (P11.md §2.4, §4.6); a directly connected peer must announce `6` as well, and one that does not is refused at `SERVER` time. P11 (ban metadata, `RV` reveal, `time` tags, numnick INVITE, split KILL) is a later negotiated extension (P9.10).
- **Our SERVER line:** `SERVER <p10.name> 1 <start> <link-ts> J10 <YY>]]] +h6 :<desc>`. `h` is needed because foreign servers (GNUWorld jupes and fake servers) sit behind us. `s` is never sent. Add `z` when the link is TLS.
- **Off by default:** no `p10` table in the network config means no border (the opt-in rule for extras).

## Topology

**Presentation.** The mesh appears to P10 as a flat tree of member servers plus a virtual Hydra server ("Presentation to P10" below).

**Inside the mesh: a foreign domain replicated through the log.**
- `State.p10: P10State { claims: BTreeMap<domain, Claim{border: OriginId, epoch: u64, since: Stamp}>, last_epoch: BTreeMap<domain,u64>, servers: BTreeMap<u16, ForeignServer{name, domain, uplink: Option<u16>, hops, link_ts, protocol, flags{hub,service,ipv6,tls}, bursting, description}>, netconf: BTreeMap<String, NetConfEntry{ts, value}> }` (serde default).
- `User.foreign: Option<ForeignUser{domain, server: u16, numnick: u32}>` and `User.account_meta: Option<AccountMeta{id: u64, flags: u64}>`, appended last with serde defaults.
- Foreign users use `User.owner = border OriginId`. Everything already works for them: chanop checks at apply, nick index, delivery, WHO and NAMES on every node.

**Borders and redundancy.**
- Signed config: `p10.domains: [{ name, role: Peer|Services, borders: [member names, by priority], uworld: [server masks], servers: [allowed name masks], numerics: allowed ranges, oper_class (P10 opers), service_oper_class (OM +o), max_users, chanmodes/umodes supported by the peer }]`.
- Link secrets and dial info live in the border's `node.toml` `[[p10_link]]`: `domain, name, address, port, tls, fingerprint, password_file, accept_password_hash, autoconnect, ping_ms, sendq`.
- **At most one active link per domain.** A second link into the same tree introduces `<p10.name>` twice; `check_loop_and_lh` (`m_server.c:123-433`) then SQUITs a link.
- **Claim:** `Payload::P10Claim{domain, epoch = last_epoch+1}`.
  - Apply accepts it only if the emitter is a configured border, no live claim exists, and the epoch is next. The first claim in total order wins.
  - The border dials (or accepts an inbound link) only once its claim is applied.
  - If a rewind voids the claim, the border closes the link (`P10Release`).
- **Release:** `P10Release{domain, epoch, reason}` on link loss. It removes the domain's servers and users (SQUIT semantics) and clears the claim.
- **Failover fencing:**
  - The Partition hook in `apply_split.rs` removes foreign users whose border is outside `side` (already true through `attached`). It clears the claim only for a **full** partition (side ⊇ `hydra_hubs`, i.e. the border was a cut-off leaf) or at `ServerRestarted`.
  - In a hub split nobody takes over. The side with the border keeps the P10 tree, as in hydra.md "Final rule".
  - The border holds the Hydra single-hub lease (`node/src/lease.rs` `lease_until`). It drops its P10 link when the lease lapses, so a standby claiming after the full-partition fence can never overlap it.
- **Merge** (`merge.rs`): per domain, the claim with the lowest `since` wins. The loser's foreign users and servers are dropped, and the loser border sees it lost and closes its link. The P10 tree then heals itself through the winner.
- **P10-side ghost:** if the old link is half-open, the hub refuses or loop-resolves the new `SERVER`. Mitigations: retry with backoff, document a low `pingfreq` in the ircu2 Connect class, and prefer a different hub for the standby (the 20-second ghost-loop rule in `check_loop_and_lh`).
- **Hot reload of a border:** the P10 socket (plaintext or kTLS) is handed over like client sockets. The link state (mirror, numnick table, partial line buffer, sendq, ping timers, SASL cookies) is serialised in the Server handover blob. Same incarnation, so no SQUIT. The 500 ms freeze cap is far below P10 ping timeouts.

## Identity mapping
- **Mesh server numeric:** `NetConfig.p10.numeric`. `check()` refuses it if it collides with a foreign server seen in config ranges. At runtime a foreign `SERVER` with our numeric or name, a member name, or an active jupe is refused (`SQ … :NUMERIC collision` or `Juped`).
- **Mesh user numnick:** replicated, see "Presentation to P10": a gateway handoff renumbers nobody.
- **Foreign user SessionId:** `derive_session_id(border_origin, counter)` (`conn.rs:1397`). `User.foreign.numnick` is replicated (needed by a future transit border); the border's reverse map is rebuilt from state.
- **Nick TS:**
  - Mesh to P10: `nick_ts.wall_ms / 1000`.
  - P10 to mesh: `Stamp{wall_ms: ts*1000, counter: 0, server/incarnation: border}`. P10 timestamps are data only and never enter the HLC; events are stamped with the border's own HLC.
- **Channel TS:**
  - Mesh to P10: `Channel.created.wall_ms / 1000`.
  - P10 to mesh: `created = Stamp{wall_ms: ts*1000, server: border}`. TS 0 maps to `wall_ms` 0 and is replaced by the first real TS, as ircu2 does (`m_burst.c:281`, `!chptr->creationtime`).
- **Account:** `+r account[:id[:flags]]` in N and `AC` (`m_account.c`).
  - P10 cannot change or remove an account (`m_account.c:146-150` treats a rename as a protocol violation). While a P10 domain is configured, `UserAccount` may only set an account once, accounts are ≤ 12 characters (ACCOUNTLEN), and the policy API validation refuses longer ones. Logout or rename on the mesh side is refused (907).
  - id and flags are carried opaquely in `User.account_meta`.
- **Host hiding:** the wire carries the real host. `+x` and the account are sent, and each server derives the hidden host. The mesh `NetSettings.hidden_host` must equal ircu2's `HIDDEN_HOST` (document; warn on a mismatch seen in WHOIS replies).
- **IP:** `User.ip` is encoded with base64 per P11.md §2.4, both v4 and v6. `""` (unknown) becomes `AAAAAA`.
- **Umodes:** mesh `UserModes` map to P10 global letters `o i w d k g r R x z I c` (P11.md §15.2). `+o` is sent only for a global oper. `+B` (bot) and setname changes are not representable and are not sent. `+s` and the snomask are local.
- **Limits:** P10 introductions accept nicks up to `MAX_NICKLEN` 15, whatever the network nicklen (ircu2 truncates at the compile-time NICKLEN). User 10, host 63, realname 50, topic 160.

## State translation

### Inbound: P10 to the mesh
`crates/p10/src/parse.rs` parses each line into a typed `P10In` and checks direction (a source not behind this link is dropped, P11.md §1.2). `translate.rs` then:
1. applies the line to the mirror; the peer has already applied it;
2. maps it to a `core::p10::P10Op`;
3. appends that to the pending batch.

The border flushes `InjectOp::P10Ops{domain, epoch, ops}` at the end of each `Server::handle` or after 512 ops / 64 KiB, so a 30k-user burst becomes about 60 events rather than 30k.

`P10Op` (core, payload 41):
- **Servers:** `Server{numeric, name, uplink, hops, link_ts, protocol, flags, bursting, description}`, `Squit{numeric, reason}` (removes the subtree and its users), `EndOfBurst{numeric}`.
- **Users:** `Nick{session, server, numnick, nick, ts, user, host, ip, umodes, oper, account, realname}`, `NickChange{session, nick, ts}`, `Quit`, `Kill{by: P10Source, target, path, reason}`, `Umode`, `Account{by, target, name, meta}`, `UserOpmode{by, target, Oper(bool)|HiddenHost}`, `Away`, `Silence`.
- **Channels:** `Burst{by, channel, ts, modes, members: Vec<(SessionId, op, voice)>, bans}`, `Create{session, channel, ts}`, `Join{session, channel, ts: Option<u64>}`, `PartAll`, `Part`, `Kick{by, channel, target, reason}`, `Mode{by, channel, changes, ts}`, `OpMode`, `ClearMode{by, channel, letters}`, `Topic{by, channel, chan_ts, topic_ts, setter, text}`, `Invite`.
- **Network:** `Gline{by, mask, active: Option<bool>, expire_ms, lastmod_s, lifetime_ms, reason}`, `Jupe{…}`, `Config{ts, key, value}`.
- `P10Source = Server(u16) | User(SessionId)`.

Apply (`apply_p10.rs`) runs the ops in order, after these checks:
- the claim `(origin, epoch)` matches; otherwise the whole batch is a no-op, which is what makes it idempotent across failover;
- every session in the batch is foreign with `domain == d` and owner == emitter.

Rules per op:
- **TS rules are strict IRCu and only here**, in the pure module `core/src/p10.rs::strict`:
  - `Burst`: zannel ±4 s (`m_burst.c:228-275`); older TS wipes our side, with Net Rider kicks for `+i` (non-oper), `+k` with a different key, `+r`, `+Z` (`m_burst.c:281-360`, P11.md §8.1); equal TS adds flags, smaller key (`channel.c` 2567), smaller limit (2453), ban union with encompassed masks dropped; newer TS adds members only.
  - `Create`: op bounced if the TS is newer or older than a day (`m_create.c:129-210`).
  - `Join`: an older TS replaces ours and wipes (P11.md §8.3).
  - `Mode`: an older TS is adopted; a newer one is ignored.
  - `Topic`: chan_ts and topic_ts checks (P11.md §8.6).
- **Nick collision:** a `Nick`/`NickChange` onto a held nick uses `m_nick.c:408-449`: user@IP differ → the younger dies; same → the older dies; equal TS → both die. TS is compared in seconds. The same function is `merge::collision_losers`, so the mesh, the P10 side and mesh heals all agree.
- **Authority:**
  - Server sources force modes (P10 semantics).
  - `Account`, `UserOpmode`, `Config`, and server-sourced `OpMode`/`ClearMode` need a uworld match (`m_account.c:125-129`, `m_opmode.c:195-207`).
  - User sources are checked against chanop status at the event's position. A refusal is a no-op, and the outbound diff then bounces it.
  - P10 opers act with `OperGrant::Foreign{domain}`, resolved to `domain.oper_class` (see operator classes in [operating.md](../operating.md)).
  - KILL of a mesh user needs a uworld server or a foreign oper whose class has KILL. Otherwise it is ignored, and the diff reintroduces the user, as an IRCu ghost would be.
- **G-lines and jupes:**
  - Global forms only. `GL <YY of mesh> …` local forms and `>`/`<` are ignored.
  - The lastmod comparison follows P11.md §10: newer wins, equal is a no-op, older makes the diff resend ours.
  - Expiry is relative at the border clock. A jupe of the mesh name or of a member is refused.
  - `SL` (S-lines): ignored and counted; there is no P10 spam filter (see "S-lines" below).
- **INVITE** (`I <nick> #chan [<chan-ts>]`, `ms_invite`, `m_invite.c:266-310`): the translator checks it against the mirror, as ircu2 does against its own state.
  - A channel the peer does not know: no further check. The `Invite` op passes; apply finds no channel and changes nothing, and the target's server sends it `:inviter INVITE <nick> :<#chan>` with the name as given.
  - A TS newer than the channel's, or no TS while the link is in burst (from the link's `SERVER` until the peer acknowledges our end of burst with `EA`, ircu2's `IsBurstOrBurstAck`): dropped silently.
  - An inviter who is not on the channel and is not a channel service (`+k`): dropped. ircu2 answers `442 ERR_NOTONCHANNEL` to the inviter; the border sends no reply.
  - Otherwise apply adds the target to the channel's invite list unless it is a member, and the target's server sends it the line and the channel operators with `invite-notify` their notice.
- **CONFIG:** keys on the allowlist `sasl.*` are stored in `State.p10.netconf`. `SE` (SETTIME) is ignored with an oper notice (the border behaves as `RELIABLE_CLOCK`).

### Outbound: mesh to P10
- `crates/p10/src/diff.rs`: `diff(mirror, project_p10(state, domain), hints) -> Vec<P10Out>`. Each line is also applied to the mirror with ircu2 semantics: TS rules on our B/C/J, and the collision rule on our N, so the mirror predicts kills the peer makes on its own.
- **What the peer now believes, recorded.** Some lines cannot take the peer exactly to the mesh's state, and the border
  records what they leave on the peer as P10 ops of its own, applied in the mesh like the peer's: a `KILL` of a P10
  user the mesh no longer holds becomes its `Quit`, and a mesh topic the peer had newer (a topic change the mesh later
  voided, for instance when a nick collision placed before it removed its setter) goes out with the peer's time, which
  the ircu2 rule requires (`m_topic.c` 207-208), and becomes the mesh's topic time too (a `Topic` from the peer's
  server with the same text and setter, so mesh clients see nothing).
- `project_p10` covers everything except the domain's own servers and users: mesh users (under YY), other domains' servers and users (future transit), channels with all members, G-lines, jupes and config.
- **Burst order** (`s_serv.c:205-279`): GL / JU / CF → S → N (+A away) → B (+T topic) → EB. The border replies EA to the peer's EB.
- **Burst flags.** ircu2 marks a server bursting (`FLAG_BURST`, `*` in `MAP`, `B` in `STATS V`) from its
  introduction with `J` (`server_estab`, `s_serv.c:153`, for the direct link; `ms_server`, `m_server.c:785-787`, for a
  server behind it; `P` sets nothing), trades that for `FLAG_BURST_ACK` (`!`, `A`) at the server's `EB`
  (`ms_end_of_burst`, `m_endburst.c:123-124`), and clears it at the server's `EA` (`ms_end_of_burst_ack`,
  `m_endburst.c:162`). It answers only its direct link's `EB` with its own `EA` (`MyConnect(sptr)`,
  `m_endburst.c:125-126`); a hub passes the `EB` and `EA` of a server linking behind it on to its other links
  (`m_endburst.c:122`, `161`). The border leaves every server it introduces with neither flag:
  - **Net burst:** our `SERVER` is `J10`; the member and Hydra servers are `P10`, being past their own bursts
    (`s_serv.c:235`), so they need no `EB` or `EA`. Our `EB` ends the burst and the peer's `EA` answers it; our `EA`
    to the peer's `EB` clears the peer's ack flag of our server. A gateway handoff is a new link with this burst.
  - **Netjoin** (a member new to the mesh, or back at the heal of a stage-2 split): `S … J10`, its users, its users'
    channel memberships as that server's own burst (`<server> B #c <ts> <num>[:o|:v|:ov],…`, packed as ircu2's
    `send_channel_modes`; ircu2 relays a linking server's `BURST` from that server, `m_burst.c`), then `<server> EB`
    and `<server> EA`, as ircu2 relays a server linking behind it. The `B` carries the mesh's TS, modes and bans where
    the peer has no channel or a newer one (it takes them); otherwise only the members, at the peer's TS, so their op
    and voice merge, and the modes follow as a `MODE`. The mesh already holds the peer's side, so the `EA` follows the
    `EB` at once. A user of the member joining later goes as `J` (or `C`) and a `MODE`.
  - The peer's `EB` for a server behind it is not answered (ircu2 does not either); its `EA` is noticed.
- **Steady state:**
  - **One change at a time** (`border.rs` `p10_step_pass`). The border keeps the state the peers' views were last
    brought up to. When every event since was applied in turn at the end of the log, the next pass applies them to it
    one by one (a P10 batch op by op) and after each projects and diffs only what that event touched
    (`ircu3_p10::scope`: the users, channels and jupes it names, the holder of a nick it claims, the actors of its
    hints, every channel of a user whose numeric changed), with that event's hints: every line has its own actor, and
    a change undone later in the same pass still goes out, as ircu2 relays each command. A G-line, which removes
    whoever it matches, is diffed whole at its step. Messages and invites go at their place among the changes (the
    node's `Output::Deliver::before`), so a message sent before its sender's `QUIT` is relayed. The peer's own batches
    send nothing back; a line of theirs the mesh refused is bounced at its step, unless a later batch of the pass
    touches the same users or channels (its lines are in the mirror already), then at the last such batch. These
    passes run after every input, without the coalescing window.
  - **The net change** (the whole projection and diff, then the messages and invites) is sent instead for mesh heals
    and splits, a P10 server's link, burst or split (or any P10 batch while one bursts), rewinds, held releases,
    snapshot loads and rebuilds, config, rules and Hydra changes, a change of the shown servers, more than
    `MAX_P10_STEPS` (4096) steps, a channel the peer holds with an older TS, and a mixed pass (a mesh change before a
    batch of the peer's, which the mirror already holds), and after our burst, the burst replay or a hot reload.
    While the state is large these passes wait for the coalescing window (ten times a whole diff's cost, at most
    250 ms) after the previous one. A step check (`Server::set_p10_step_check`, on in the border tests and the
    simulator) compares every step with a whole diff and requires every pass to leave nothing to send.
  - J / C / L / K / M / T / I / Q / N / A / AC / D come from `irc::diff::Hints::from_events` (`diff.rs:127-255`), so the actor appears as the P10 source. Without a hint the change is server-sourced (`YY M …`).
  - A service's burst join (`ServiceAct::BurstJoin`, service-members.md) past its server's burst goes as GNUWorld's
    `xServer::JoinChannel` sends it (`server.cc` 1478-1497): the pseudo-user's `J #c <ts>` (`C` where the peer has no
    channel) and `<service server> M #c +o <pseudo> <ts>`; the channel's modes come from that server too. An older TS
    goes as a `BURST` from the service's server, which ircu2 takes outside a net burst (`m_burst.c` 203-206) and
    applies with its TS rules, kicking its own Net Riders. While the service's server is still in its netjoin the
    membership is part of that server's `B` (above).
  - Any other mesh channel older than the peer's (a heal whose older instance had no netjoin of its own, as after a
    soft split; a service's `MODE` with an older channel timestamp, service-members.md) gets the older TS with a
    `MODE` carrying it (`channel.c` 3516-3526), which the peer takes without wiping anything: the mode changes the
    diff would send go with it (the first line carries the TS; with nothing to change, `-l` on a channel without a
    limit, or its own limit again, both of which the peer ignores after taking the TS, `channel.c` 2436-2450), then
    the departures, arrivals (`J #c <ts>` at the channel's own TS now, so no `JOIN` wipes either, `m_join.c`
    406-432) and their status, explicitly. A `BURST` with the older TS would wipe the peer's modes, bans and every
    member's op and voice, which ircu2 does only at a net junction. Each server relays a `MODE` that changed something
    with its channel's TS (`modebuf_flush_int`), so the servers behind the peer take it too; a `MODE` that changes
    nothing is not relayed, so then only the peer takes it at once. A later gateway's net burst (a border move)
    carries the same TS and wipes nothing.
  - Net Riders of a `BURST` (a peer's `B`, a service's older burst join) are kicked by the side that owns them, as
    each ircu2 server kicks only its own users (`m_burst.c` 306-317): the mesh kicks its users and the border sends
    each as `<its server> K #c <rider> :Net Rider`; the peer's servers kick theirs and their `K`s come back.
  - A mesh KILL, of a P10 user or of a mesh user, is sent as ircu2 relays a remote kill (`m_kill.c` 134): `<killer> D <victim> :<path> (<reason>)`. The killer is the operator's or the service pseudo-user's numnick, with the path `<its server>!<its displayed host>!<its nick>`, or, for a service member's server-sourced KILL, that member's P10 server, with the path `<server>!<server>`. The peer then quits the victim with `Killed (<killer> (<reason>))`. The hint is keyed by the victim's session, and a P10 victim is no longer in the replicated state by then, so the border looks it up in its translator. A kill the border cannot attribute is sent from our server as `<our name> (<reason>)`.
  - BURST packing and continuations, and the mode order `s|p m t i n r D R c C u M Z l k`, follow P11.md §8.1 and §15.1.
  - Mode letters are filtered to the domain's `chanmodes`; an unknown letter in B is a protocol violation at `m_burst.c:297`.
- **Mesh 3-way heals → strict P10:** the border never shows a mesh heal as a P10 burst. The mirror diff emits:
  - `YY B #c <older ts> +modes members:o … :%bans` outside a netburst (accepted, `m_burst.c:203-206`). P10 applies strict rules: it wipes the newer side and kicks Net Riders.
  - then `YY M #c +o … <ts>` for members the 3-way merge kept as ops.

  P10 servers end at the mesh's merged state. P10 bursts and joins entering the mesh stay strict (4.1). Cost: HACK(3)/(4) notices for P10 opers on these corrections.
- **Rewinds and refused P10 ops:** the mirror differs from the projection, so the diff sends the reverse (`YY M #c -m <ts>`, a re-JOIN after a voided KICK, a re-NICK after a voided KILL). This is ircu2's bounce behaviour.
  - The peer's own `MODE` and `KICK` are applied to the mirror as they are: its server relays a user's only after
    taking it (`ms_mode`, `m_mode.c` 232-251; `ms_kick`, `m_kick.c` 236-260), so the user was an operator there even
    when a deop of ours was on the way. The mesh refuses it, and the diff bounces it as ircu2's receiving server does.
    A zombie (one of our members the peer kicked, until its `PART`) keeps its op for its own lines, as ircu2's does.
  - A channel the peer's line left to our members alone may have been destroyed there before our members' `JOIN`s
    arrived; the mirror then takes it as created again by those `JOIN`s, and the diff puts the modes and ops back.
    It does so only while the peer may not have taken those lines: the border sends a `PING` (AsLL form) after lines
    that put our users on channels, and the peer's answer shows it took everything before it (the link is FIFO both
    ways). Put back without need, the ops could cross a later change of the peer's (a `CLEARMODE`).
- **SILENCE:** a mesh user's list goes to the peer in full, as `<user> U * <updates>` (removals, then additions), with
  the net burst and at every change. ircu2 broadcasts only removals and exceptions (`forward_silences`,
  `m_silence.c` 203-244) and sends a positive silence back lazily, toward the server of a sender it silenced
  (`is_silenced`, `s_user.c` 1597-1636); a remote user's list takes any update, so the peer holds the mesh's list and
  blocks such messages itself. No burst of ircu2 carries a list. A P10 user's `U` updates the mesh's copy of its list
  (without the limits its own server checks): what its server broadcast or sent back.
- **Never sent to P10:** TAGMSG, client tags, `+B`, realname changes (setname), `+e` (`check()` refuses `ban_exceptions` with a P10 domain); `&` channels do not exist.

### Splits and SQUIT
- **P10 SQUIT:** `Squit` removes the subtree; clients see QUIT `*.net *.split` through the existing diff.
- **Border link loss:** `P10Release`.
- **Mesh split:** far mesh users disappear → individual `Q :*.net *.split`. At the heal they come back as N plus TS corrections (4.2). (Superseded: a member split off at the second stage is one `SQUIT` of its server; see "Presentation to P10".)

### Messages
- **P10 → mesh:** P / O / WC / WV / WA / WU / DS are submitted with `Server::submit_message` from the foreign SessionId, with `after_seq` set to the last batch, so they follow the JOIN.
- **Mesh → P10:** `Deliver` to a P10 link happens once per message, if the domain has a recipient and the message did not originate from that domain; P10 relays it inside its own tree.
- **Order:** a message goes at its place among the changes, before the first change of its node call that came after
  it (`Output::Deliver::before`), so neither overtakes the other; in a pass that sends the net change, after the
  diff.
- **CPRIVMSG / CNOTICE:** converted to P/O.
- **INVITE (mesh → P10):** an applied `ChannelInvite` whose target is a P10 user (a mesh user's, or a service pseudo-user's act as shown) goes to the peer as ircu2's `m_invite` relays one toward the target's server (`m_invite.c:183-185`): `<inviter> I <nick> <#chan> <chan-ts>`, the nick and channel TS as the mirror holds them. It goes at its step (checked against the state then, so the target's `JOIN` or the channel's end later in the same read does not drop it), or with the messages after the diff in a pass that sends the net change, and is dropped like a delivery when its origin or the inviter's server is not shown. A P10 user's own `Invite` op is never sent back. A service member's `ServiceAct::Invite` without a pseudo-user is refused when submitted: `ms_invite` refuses an invite from a server (`m_invite.c:241-247`).
- **`nick@server`:** add target parsing to `commands/privmsg.rs`. It is routed to the border only when the server is foreign and `+s` (P11.md §9.1), so `X@channels.undernet.org` works.

### Remote queries
- **P10 → mesh:** `W/R/TI/V/AD/F/MO/LU/E/TR <YY>` are answered by the border as the mesh server, reusing the command handlers with a "remote requester" sink that sends `YY <nnn> <numnick> …`. WHOIS idle is fetched from the owner node by node Query.
- **Mesh → P10:** extend `server/remote.rs` targets to foreign servers. The query goes by node `Query` to the claim holder, which sends `<numnick> W <YY> :nick`. The border collects numerics addressed to that numnick until the command's terminator (318 / 219 / 351 / 391 / 259 …) or 10 s, then answers by `QueryReply`.
- LINKS and MAP list foreign servers under the mesh server. PRIVS (PR) is answered from the class.

### Opers
- Mesh global opers propagate as `+o`; P10 trusts server-propagated modes (P11.md §7.3).
- P10 opers get `OperGrant::Foreign{domain}` → `domain.oper_class` (scope Network).
- Services `OM <user> +o` (uworld with oper flag) → `OperGrant::Service{class: domain.service_oper_class, scope}`. That is the "services grant class+scope" path. `-o` deopers; `OM +x` forces host hiding (P10 relays it only when `NETWORK_FEATURES`; accept it). Only the user's own server applies a user `OM` (`ms_opmode`), and its `send_umode_out` tells every server, the direction the `OM` came from included: the border sends the user's `M` to the peer as for any other umode change of a mesh user (`+o`, then the `+wg` the home server sets as `make_oper` does; `-o`; `+x`, also without `NETWORK_FEATURES`, since it is the home server's own change). The mirror does not apply a user `OM` to a mesh user, so the diff sees the change.

### Hydra and resume
- One numnick per session; promotion, standbys and holds are invisible to P10.
- A held (resumable) session stays introduced, as in the client view.
- A KILL from P10 ends the whole session (as in A4). As the victim's server, the border sends no `QUIT` for it (ircu2's `FLAG_KILLED`); the only line back is `ms_kill`'s bounce towards the kill's direction, `<our> D <victim> :<path> (Ghost 5 Numeric Collided)`, which the peer drops as a kill of an unknown user.
- A KICK of a mesh user from P10 is acknowledged as the user's own server does in `make_zombie` (`channel.c`): `<user> L <#chan>` back to the link, which takes the zombie member off the peer's channel. The diff sends nothing more for it.
- A P10 user's `L #c :reason` keeps its reason (`P10Op::Part`): mesh clients see `PART #c :reason` as ircu2's `joinbuf_join` renders it (`channel.c`), and a bare `PART #c` for none or an empty one (`ms_part` takes an empty reason as none, `m_part.c`). A `J 0` parts every channel with IRCu's `Left all channels` (`m_join.c` `last0`).

## Services (GNUWorld)

**What X needs and the mapping:**

| X needs | Mesh mapping |
| --- | --- |
| link with `+s` | domain role Services |
| N with `+k` | `UserModes.chserv` |
| B outside burst to join with op | strict `Burst` |
| M / OM / CM, `+R` | server-forced; `+R` only from servers/OperMode |
| AC | `UserAccount` + `account_meta`, then `+x` through `rules::displayed_host` |
| OM user `+o` / `+x` | 4.6 |
| GL, JU (fake servers behind X) | foreign servers with uplink = X |
| K, T, I, D, Q, SQ, EB/EA | as 4.1 |
| CF `sasl.*` | kept in the border's link mirror (`Mirror::config`, not replicated); read by the SASL relay |
| XQ/XR `sasl:` | the opt-in SASL relay, see "SASL: relay to the P10 services" |
| XQ/XR `service:` | a service member's `XQUERY` (scope `query.xquery`, e.g. `ISUSER` to mod.cservice), see "Service members' XQUERY" below |
| XQ/XR from operators | not relayed: ircu3 does not port `mo_xquery` |
| `nick@server` PRIVMSG | 4.4 |
| WHOIS on X | answered by GNUWorld `msg_W`; numerics relayed |

**SASL and the policy API.** They answer different questions, so neither replaces the other:
- The **policy API** is per-node admission and SASL. It is split-tolerant. In production it is the SASL backend. Undernet's natural home for it is the existing **cservice-api** (REST over the same cservice DB).
- The **P10 services link** is the channel-services and state authority (X, ccontrol, chanfix).
- **Opt-in relay** (`[sasl] backend = "p10"`, built): every AUTHENTICATE step goes to the gateway hosting the border, which relays it to the services server of the P10 network config as ircu2 does. See "SASL: relay to the P10 services".
- **Precedence:** if both are configured, the policy `authenticate` hook wins for SASL. AC from a uworld server is always applied. Both write the same `UserIntroduce.account` / `UserAccount`.
- **Oper grant:** services `OM +o` → class from `domain.service_oper_class`. The policy path keeps `set.oper` as for any services login.
- **ircu2 side configuration for the mesh server:** `Connect` with `hub = "*"`, plus `UWorld { name = "<p10.name>"; }`, which is needed for AC of post-registration logins on mesh nodes. Without it, accounts are visible to P10 only through N at introduction.

## Ordering and consistency
- **Injection:** origin is the border's own `OriginId`; stamps come from the border HLC at receipt.
- **Rules gate:** the P10 payloads (`P10Claim`, `P10Release`, `P10Ops`) are part of rules version 1. A node refuses `InjectOp::P10*` without a signed config naming the border, and the border neither dials nor accepts before its claim applies.
- **Batches:** each `P10Ops` batch is one atomic log position, keeping P10 order per link. Rewinds re-apply the batches at their key. Divergence is corrected by the outbound diff, never by re-sending inbound.
- **Failover idempotence:** epochs (claim) and full reintroduction. An old border's late batches are no-ops. A crashed border's unconfirmed batches don't matter, because `ServerRestarted` removes its domain anyway.
- **Backpressure:**
  - Inbound: stop reading the socket while `Node` pending injects exceed N (TCP backpressure up to the peer's sendq).
  - Outbound: lines go to the link's send queue as they are made. What waits for a pass (a net pass inside its coalescing window, or any pass while the node is not ready or a batch of the peer's is not applied) is kept as events, hints and messages, at most 10,000 of each, never as rendered lines; past 4096 steps a pass sends the net change. The send queue holds up to the link's `sendq` (default 20 MiB), then the link closes with "Max SendQ exceeded", as IRCu does.
  - PING/PONG as AsLL (P11.md §6.2); ping timeout closes the link.

## Security
- **Link auth:**
  - TLS with a pinned peer fingerprint by default (ircu2 supports this in the Connect block, `m_server.c:613-637`). Plaintext needs `allow_plaintext = true`.
  - P10 PASS is plaintext on the wire: the border verifies the inbound one against an argon2 hash (`accept_password_hash`) and reads its own outbound password from a 0600 `password_file`. No secrets go in the signed (replicated) config.
- **Trust boundary:** a P10 peer can do anything a server can. Limits come from the signed config, checked in apply so every node agrees:
  - allowed server name masks and numerics;
  - `uworld` list for AC / OM / CM / CF / user OM;
  - `oper_class` caps what P10 opers may do to mesh users;
  - KILL of mesh users only from uworld servers or classes with KILL;
  - `max_users`;
  - CF key allowlist;
  - jupes of the mesh or members refused; SETTIME ignored;
  - local G-line forms refused.
- **Abuse:** 512-byte lines, a protocol-violation counter that closes the link past a threshold, batch caps, numeric/name collision refusal, and a rate limit on ghost reintroduction.

## The gateway process (`ircu3-gateway`)

P10 runs outside the ircd: the gateway member runs its own program, `ircu3-gateway` (`crates/gateway`). It is a full
mesh member, not a proxy: the process holds the same sans-IO `Node` and `Server` as an ircd, links to its hubs, keeps
the replicated state, answers mesh queries and applies every event; the border protocol stays in `crates/irc`
(`server/border.rs`) and `crates/p10`, sans-IO. Only the process around them differs. Both programs are thin binaries
over `crates/host` (`ircu3-host`), which takes a `launch::Profile`:

| | `ircd` (`Profile::Server`) | `ircu3-gateway` (`Profile::Gateway`) |
| --- | --- | --- |
| Members it runs | hubs and leaves | the gateway member |
| Listeners | mesh, admin API, client (TLS, plaintext, `[[port]]`: WebSocket, PROXY, Cloudflare) | mesh, admin API, `p10_listen` |
| Lookups | DNS and ident of clients | none |
| Config file | `node.toml` | `gateway.toml` |
| Keys refused | `p10_listen`, `[[p10_link]]` | every client-facing key (`[policy]`, `[sasl]`, `[registration]`, `[resume]`, `[[port]]`, `[[class]]`, `[[oper]]`, client listeners and limits, …) |
| Reload | `REHASH`, SIGHUP | SIGHUP |
| Upgrade | `ircd upgrade`, SIGUSR2 | `ircu3-gateway upgrade`, SIGUSR2 |

One parser reads both files (`config::load(path, profile)`): it refuses a key the profile does not run, naming it,
and a `server_name` whose role belongs to the other program (a gateway member in the ircd, any other member in the
gateway; a service member in either). So an ircd can never be the member `p10.gateway` names at start: its border
code (`Node::is_p10_gateway`) stays closed, and it has no P10 socket to open, as it reads no `[[p10_link]]`.

What the gateway keeps of an ircd's process: mesh links, the admin API (`/state`, `/summary`, `/network-config`,
`/network-chain`, `/upgrade`), TLS for P10 links (the mesh certificate), `[upgrade]`, `[admin]` and the MOTD (P10
users' `AD` and `MO` are answered from them), seed bootstrap, and hot reload. The handover is the ircd's: P10 links
and `p10_listen` cross as descriptors (kTLS for TLS links) with their link records and the border's protocol state,
in the same incarnation, so the P10 side sees no SQUIT (`crates/gateway/tests/upgrade.rs` checks it between real
processes). With no operators of its own, the gateway reloads `gateway.toml` on SIGHUP.

## The gateway takes no clients

A gateway member runs the border and serves no IRC clients: `Server::takes_clients()` is false on a gateway member
(`Server::is_gateway`: its role in the applied signed config) as on a service member, and a client connection that
reaches its irc layer anyway is closed at once (`ERROR :Closing Link: this server is a gateway and takes no
clients`). Every mesh user is another member's client, so the border keeps no special case for clients of its own;
everything a mesh client does with the P10 side crosses the mesh:

- **Messages** reach the gateway as any mesh message and go over the link from the sender's numnick ("Outbound").
- **Queries of a P10 server or user** come as `RemoteRequest::P10` query frames (see "Remote queries"). A numeric the
  peer sends a mesh user that no query waits for goes to the user's server as a `RemoteRequest::P10Numeric` query
  ("Unsolicited numerics" below).
- **Registration checks** for a P10 server come as `RemoteRequest::Iauth` (`regcheck::Route::Remote`); a check that
  cannot be asked at all is `Route::Unreachable` (read as `Border` from an older build's state).

**Operator notices.** What only the border can notice goes to every server's operators. `Server::snotice_network(mask,
text)` on a gateway member submits the mesh message `SendMessage { from: SERVER_SENDER (session 0), kind: Notice,
target: Broadcast, text, tags: {"ircu3/snotice": "<mask in decimal>"} }` (`server/notices.rs`, `TAG_SNOTICE`); on any
other server it is a local `snotice`. A receiving server (`server/delivery.rs` `queue_delivery`, then
`network_snotice`) shows it as its own server notice (`:<its server name> NOTICE * :*** Notice -- <text>`) to its
clients whose notice mask has a bit of the mask, when the message comes from a member of role `gateway` in its applied
config, from session 0, is a `NOTICE` to the broadcast target carrying only that tag with a non-zero mask, and its
origin is visible; anything else is dropped and counted (`ServerCounters::network_notices_dropped`). It never reaches
a client as a message, the border does not relay it to the P10 side (`p10_delivered`), and clients cannot send the tag
(only `+` tags pass `commands::relay::client_tags`). A build that does not know the tag finds no user as the sender
and drops it. Delivery is best effort, as for any mesh message: a server cut off from the gateway misses what was sent
meanwhile, and a gateway that lost its hubs reaches no one with its `No hub reachable` notice (operators see the P10
side's `Net break` from their own observation).

| Notice | Mask |
| --- | --- |
| `HACK(4): <source> MODE <channel> <changes> [<ts>]` of a P10 `OPMODE`, `CLEARMODE` or uworld server's `MODE`, and `Deop of +k user on <channel> by <server>` (computed before the op applies, with the gateway's head-in-sand settings) | `HACK4` |
| `Nick collision on …`, `Nick change collision from …` | `OLDSNO` |
| `Protocol Violation from <peer>: <why>` (at most `VIOLATION_NOTICES` per window) | `HACK2` |
| `Link <peer> cancelled: IPv6 support (+6) required`, `SETTIME <ts> from <peer> ignored: …`, `Received SQUIT <server> from <server> :`, `Received ERROR message from <peer>: <message>` | `OLDSNO` |
| `Completed net.burst from <peer>.`, `<server> acknowledged end of net.burst.` | `NETWORK` |
| `P10 link to <peer> closed: Too many protocol violations (<n> in 60 s)`, `P10 link to <peer> closed: <gate reason>` (the link gate closing the link: `P10 gateway moved`, `No P10 border configured`, `No hub reachable`, `Waiting for the hub lease to settle`, `Catching up with the mesh`, `P10 gateway handoff in progress`) | `NETWORK` |

Every server still derives the notices it can see in the replicated state itself: `Net junction`/`Net break` of P10
servers, remote connects and exits of P10 users, and `Received KILL message … Path: …` of a P10 server's
(`SERVKILL`) or operator's (`OPERKILL`) kill.

**WHOIS from the P10 side.** `W <us> :<nicks>` is answered from the replicated state (`311`, `319`, `312 <p10.name>`,
`301`, `671`, `313`, `330`, `338`, `318`), but only the server a user is connected to knows its idle and signon time
and its WebIRC gateway (`317`, `320`; ircu2's `MyConnect`). The border (`Server::p10_whois`) first sends
`RemoteRequest::WhoisIdle { sessions }` to each member owning a mesh user named (not P10 users, not a service's
pseudo-users, at most 50 users), which answers with a `WhoisIdleReply` (per user: idle seconds, signon time, the WebIRC
block's description if the client came through one). Once every member answered, or refused, or after
`WHOIS_IDLE_WAIT_MS` (5 s, an early sweep), the answer goes out with the details folded in where `do_whois` puts them
(before `318`), with the usual visibility (`parc >= 3`; `+I` hides `317` from a non-operator; `320` under
`HIS_WEBIRC` to operators only). A member that does not answer, or a build without the request, leaves its users'
details out. At most `MAX_PEER_QUERIES` (100) such answers wait; past that one is answered at once without details.
The waiting answers are not carried across a hot reload of the gateway.

**Unsolicited numerics.** ircu2's `do_numeric` forwards any numeric a server sends a user to that user's client, not
only a query's answer. A numeric the peer addresses to a mesh user that no `PeerQuery` waits for (`Server::p10_numeric`)
is mapped as `do_numeric` maps it (below 100 to 1xx; SASL's `900`-`908` dropped) and sent to the member owning the user
as `RemoteRequest::P10Numeric { session, server, code, text }` (`text`: the parameters after the target, as on the
wire), not to a service's pseudo-user. The member (`Server::p10_numeric_deliver`) takes it only from the gateway of its
applied config and gives it to the user's connection as `:<server> <code> <nick> <text>`, from its own server name
under `HIS_REWRITE` unless the client is an operator (`s_numeric.c` 96-99), and answers with an empty `RemoteReply`.
A Hydra session's primary gets it, its standbys do not: the owner is the primary's server, and a standby or pending
connection there is skipped. A line that does not parse with the nick as its first parameter is dropped and counted
(`dropped_lines`). A build without the variant passes the query up unanswered and the numeric is lost, as before.
Tests: `border/tests.rs` `p10_numerics_below_100_are_shifted_and_sasl_numerics_dropped`,
`p10_numerics_forwarded_unasked_follow_his_rewrite_and_reach_only_the_primary`,
`a_p10_numeric_from_another_member_is_dropped`; sim `p10.rs` `p10_unsolicited_numerics`.

**LINKS and MAP** on any server show the gateway like any other member: in LINKS one hop behind its hubs, with the P10
tree below it (`<peer> <gateway's name> :<hops>`); in MAP a row whose user count leaves out the P10 users (they count on
their P10 servers' rows), followed by the P10 tree under a `<gateway's name> (P10)` line, drawn as ircu2's `dump_map` draws its map (`|-<server>
<n>u` before a server with a later sibling, `` `- `` before the last, `| ` under an open branch; a server the mask refuses
is left out with everything behind it).

**Tests.** `crates/irc/src/server/border/tests.rs` drives the gateway's `Server` with a real hub (`hub2`, a second
`Server` whose mesh bytes are carried at once) holding the test clients: the gateway refuses a client; the notices
reach hub2's operators (`HACK(4)`, collisions, violations, `Completed net.burst`, `EA`, `Received SQUIT`, `Link …
cancelled`, a gate closing the link) as tagged broadcasts, and the same message from another member is dropped and
counted; a P10 `WHOIS` waits for the owning member and answers with `317`/`320` or without them after the wait;
queries, checks and `STATS l <gateway>` from hub2's clients; LINKS and MAP. `crates/sim/tests/p10.rs`
`gateway_and_hubs`: the gateway refuses a client, operators on every hub see `HACK(4)`, a nick collision and a
protocol violation, a hub operator's `VERSION` of a P10 server is answered over the link, and a P10 user's `WHOIS` of
a hub's client carries `317`.

## Registration checks: the XQ/XR relay for `iauth:`
The border's part of the registration checks (`crates/irc/src/server/border/xquery.rs`,
the pipeline in `crates/irc/src/server/regcheck.rs`, operating.md "Registration checks"). `iauth:` only: no `spam:`,
no operator `XQUERY`; the opt-in SASL relay shares the tokens under `sasl:` (see "SASL: relay to the P10 services"),
service members' `XQUERY`s under `service:` (see "Service members' XQUERY").

- **Out.** A check of a mesh client aimed at a P10 server (ccontrol, dronescan, a verify service) leaves the border
  as `<our YY> XQ <server YY> iauth:<token> :<query>` (ircu2's `iauth_cmd_xquery` form; GNUWorld's `msg_XQ` wants
  its own numeric as the target). `<token>` is the border's counter. A server that is not in the P10 state or no
  registered link: unreachable at once (ircu2 answers iauthd's `X` with `x … :Server not online`); at most 10 000
  tokens wait, beyond that unreachable too.
- **In.** `<YY> XR <target> iauth:<token> :<reply>` is taken only when `<YY>` is the server that token asked and
  `<target>` is us (our numeric or P10 name). ircu2's `ms_xreply` dispatches on the routing alone (`m_xreply.c`
  119-138), so a reply from another server or for another server is dropped here. The reply goes to the asking
  check; `OK`/`NO` end the token, `MORE`/`AGAIN` keep it. A token idle for 10 minutes is forgotten. A client that
  leaves while its check is out: `XQ <server YY> iauth:<token> :DISCONNECT` (iauthd-c PR #2).
- **Members other than the border** reach it with the existing node query frames (`node/query.rs`; the
  same path as the remote queries toward P10 servers, `RemoteRequest::P10`): `RemoteRequest::Iauth { key, server,
  query }` to the border, acknowledged `IauthAck::Sent` or `Unreachable` (a refused or unanswered frame is
  unreachable too); each `XR` comes back as a `RemoteRequest::IauthReply { key, text }` query from the border, which
  the asking server takes only from the member that is the P10 border and only for a check it sent there; `IauthDone
  { key, disconnect }` forgets a token (and sends `DISCONNECT`). Query frames, not a new frame kind: a query has one
  answer, so the replies (several for `MORE`/`AGAIN`, then `OK`) travel as queries of their own. The frames are
  flooded and verified as every query (only the queried member answers); the routing check of
  the `XR` itself is the border's.
- **State.** The tokens are a field of the server (`XqRelay`, MessagePack named, `serde(default)`), so they cross a
  hot reload with the link (the link's protocol state travels in the host's record as before); the checks of each
  connection and their keys are in the blob too.
- **Rules.** Nothing replicated changed: the relay is a border behaviour, the checks are node-local. The signed
  config carries `registration_checks` (`netconfig/codec.rs`).
- **Tests.** `crates/irc/src/server/border/tests/xquery.rs` (`XQ` out, `XR` in, an `XR` from another server or for
  another server ignored, the relay for another member, `DISCONNECT`, a handover), `crates/sim/tests/p10.rs`
  (`p10_checks_refuse_and_accept`, `p10_checks_peer_gone`, with `SimP10Peer`'s ccontrol-like `CheckService`), and the
  opt-in `crates/scenarios/tests/ccontrol.rs` against real GNUWorld `mod.ccontrol`.
- **From a P10 server to a service member** (`crates/irc/src/server/border/p10_checks.rs`). An ircu2 server whose
  iauthd asks a mesh service member sends `<asker> XQ <member YY> iauth:<routing> :<query>` (`iauth_cmd_xquery`,
  `s_auth.c` 2475-2476). The border sends it to the member as `RemoteRequest::Iauth { key, server, query }` with a
  key of its own and the line unchanged, and each `RemoteRequest::IauthReply` of that member back as `<member YY> XR
  <asker> iauth:<routing> :<reply>` (`ms_xreply` hands it to iauthd as `X <member's name> …`, `m_xreply.c` 129-130);
  `OK`/`NO` end the check. Only a service member with `query.answer` that a check of the signed config names may be
  asked; any other target, a refused or unacknowledged query, gets `ms_xquery`'s `402 * :Server has disconnected`
  (`m_xquery.c` 135-137) at once. `IauthDone` tells the member the check is over: with `disconnect` on iauthd-c's
  `DISCONNECT`; without it when the asker introduces a user with the check line's IP and nick (or the only one of
  that IP), when the asker leaves the P10 side, or after 10 idle minutes. Existing query frames and payloads only; the
  open checks are a `serde(default)` field of `XqRelay`. Tests `crates/irc/src/server/border/tests/p10_checks.rs`,
  `crates/sim/tests/services.rs` (`an_ircu2_servers_iauthd_asks_a_service_member`).

## Service members' XQUERY: the `service:` relay

A service member holding `query.xquery` asks a P10 server anything, as an ircu2 server's `XQUERY` (`m_xquery.c`),
e.g. RustWorld's ccontrol asking GNUWorld's mod.cservice `ISUSER +<account>` for an offline account's id
(`cservice.cc` `doXQIsCheck`, answered `ISUSER YES <id>:<user_name>:<flags> …`, `ISUSER NO <name> …`, then `ISUSER
EOL`). Same file and tokens as the registration checks.

- **Out.** The member sends `RemoteRequest::XQuery { key, server, routing, query }` to the border, which checks the
  member's grant and sends `<member's YY> XQ <server YY> service:<token> :<query>`: the source is the asking member's
  P10 server, as ircu2's `ms_xquery` forwards an `XQUERY` with its sender (`m_xquery.c` 137-139), or the mesh's own
  numeric while the P10 side has not been shown that server. Acknowledged `IauthAck::Sent`; `Unreachable` for a
  server that is not in the P10 state, no registered link, no scope or too many tokens (ircu2's `ms_xquery`: `Server
  has disconnected`).
- **In.** `<YY> XR <target> service:<token> :<reply>` is taken only from the server asked and naming the server the
  `XQ` came from; it goes to the member as a `RemoteRequest::XReply { server, routing, text }` query with the
  member's own routing. Plain `XQUERY` has no final reply: the token stays until the member sends
  `RemoteRequest::XQueryDone { key }` (no `DISCONNECT` is sent) or is idle for 10 minutes; each reply restarts the
  wait.
- **Tests.** `crates/irc/src/server/border/tests/xquery.rs` (`XQ` out from the member's server, `XR` lines back, a
  spoofed one dropped, unlinked server, no scope, idle expiry, a handover) and `crates/sim/tests/services.rs`
  (`a_service_xquery_of_a_p10_server_through_the_border`).

## SASL: relay to the P10 services

An opt-in SASL backend for networks whose accounts live only in GNUWorld (`[sasl] backend = "p10"` in an ircd's
`node.toml`, operating.md "Choosing the SASL backend"). The client's server relays every `AUTHENTICATE` to the
gateway hosting the border, and the border speaks the ircu2 IRCv3 fork's protocol (`ircd/m_sasl.c`, `ircd/sasl.c`)
to the services. Code: `crates/irc/src/sasl_relay.rs` (shared parsing), `SaslState::relay_*` in `sasl.rs` (the
connection's exchange), `server/sasl_relay.rs` (the client's server), `server/border/sasl.rs` (the border).

- **Services server.** The P10 network config names it: `sasl.server` (a server mask, ircu2 `match`) and
  `sasl.mechanisms` must both be set (`CF`, kept in the link's mirror). The first matching server, by numeric, with no
  server on the path to it still bursting is used (`sasl_find_server`). Without one the relay is unavailable.
- **Capability.** The client's server asks the border every 10 s (`RemoteRequest::SaslRelayInfo`, answered with a
  `SaslRelayStatus`: available, mechanisms, `sasl.timeout`). While available, `sasl` is offered with
  `sasl.mechanisms` as its value (normalized: names of letters, digits, `-`, `_`, at most 200 bytes); otherwise it is
  neither listed nor accepted, as ircu2's `sasl_available`. There is no `CAP NEW`/`DEL`.
- **Client side**, in ircu2's order: `461`; ignored without the capability; `907` with an account; `904 :The login
  server is currently disconnected.  Please excuse the inconvenience.` while unavailable (an exchange in progress
  ends); `905` over 400 bytes (the exchange goes on); `*` ends the exchange, `906`. Without an exchange the parameter
  is the mechanism: one of the list starts an exchange, another is `908 <list>` and `904`. Within an exchange each
  parameter is relayed as it is (the services do the 400-byte chunking); one that is not a single printable word
  ends the exchange with `904`.
- **Steps.** `RemoteRequest::SaslRelay { key, step }` to the gateway of the applied config, `key` per exchange of the
  asking server. The first step carries the mechanism, the client's address and certificate fingerprint, and its
  session once registered. The border acknowledges with `IauthAck`; `Unreachable` (no services server, no registered
  link, an unknown exchange, a word that fails the border's own checks), a refused or unanswered frame, or no gateway
  at all is `904 …disconnected…` for the client.
- **Wire.** First step: `<us> XQ <server> sasl:<cookie> :SASL <ip> <fingerprint|_> <mechanism>`, or `SASL <numnick>
  <mechanism>` for a registered user the services know (`m_sasl.c` 199-209). Later steps: `SASL <data>`. The cookie
  is a token of the `XQ` relay (shared counter with `iauth:`).
- **Replies.** `<server> XR <us> sasl:<cookie> :<reply>` is taken only from the server asked, while it still matches
  `sasl.server`; anything else is dropped. `SASL <data>` (one printable word) becomes `AUTHENTICATE <data>`; `OK
  [<account>[:<id>[:<flags>]]]` logs in (`903` at once, `900` with the welcome before registration; `900` and `903`
  after it); `NO <reason>` is `904 :<reason>` (control characters dropped, at most 300 bytes). `OK` and `NO` end the
  cookie. A bare `OK` for a registered user (GNUWorld sets the account with `AC` first) is completed by the border
  with the account the services gave that user. The reply reaches the client's server as
  `RemoteRequest::SaslRelayReply { key, text }`, which it takes only from the configured gateway.
- **Login.** As with the other backends: the account (at most 12 characters) and its id go into the registration
  event, or a `UserAccount` once registered; a login whose account the services already set with `AC` is answered
  `900`/`903` without a second change. A relayed login carries no operator grant.
- **Timeout and ends.** An exchange ends `904 :Authentication timed out` after `sasl.timeout` seconds (default 30;
  at most 600 taken), as `sasl_timeout_callback`. `*`, the timeout, registration (`906`), `CAP REQ :-sasl` and the
  client leaving send `RemoteRequest::SaslRelayDone`, and the border forgets the cookie; the services are told
  nothing, as in ircu2. A refusal counts towards the connection's failure limit and the address's login backoff; a
  disconnected answer does not.
- **Losses.** At each sweep the border drops the cookies whose services server or link went and tells their askers
  (`RemoteRequest::SaslRelayLost`): `904 …disconnected…`. A cookie nobody ended is forgotten 30 s after the
  timeout.
- **Security.** Responses (PLAIN passwords) cross the mesh in query frames between the client's server and the
  gateway, and the P10 link; they are never logged (`Debug` redacts them). Every relayed word is checked on both
  members (one printable word of at most 400 bytes; reply texts at most 450 bytes).
- **Handover.** The border's cookies are part of its blob (`XqRelay`); the client's server keeps its keys and last
  status in its blob and each exchange in its connection's state.
- **Split behaviour.** The relay depends on the gateway and the services server being reachable: on the far side of
  a split it answers `904 …disconnected…`. The policy API and service-member backends are split-tolerant and stay
  the recommended ones.
- **Tests.** `sasl_relay.rs` and `sasl.rs` units, `crates/irc/src/server/border/tests/sasl.rs` (with GNUWorld as the
  services server: before and after registration, refusal, abort, spoofed `XR`, unavailable and lost services, the
  timeout, a client leaving, a handover), and `crates/sim/tests/p10.rs` `p10_sasl_relay` with `SimP10Peer`'s
  `SaslService`.

## S-lines

There is no P10 spam filter. The mesh's spam filter is a service member holding the `sline` scope
(service-members.md §6, operating.md "S-lines"): it sets the replicated S-lines (`ServiceAct::Sline`) and answers the
verdicts on held messages over the mesh. The border has no part in either.

- **`SL` in.** `<YY> SL <+|-> <lastmod> <expire> <types> :<pattern>` still parses (`Body::Sline`,
  `crates/p10/src/parse.rs`; a malformed one is a protocol violation), and is then ignored: the translator produces no
  op (`LinkEvent::SlineIgnored`) and the border counts it (`STATS s`, `P10 S-lines Ignored`). `P10Op::Sline` is kept
  for the encoding only; apply changes nothing for one.
- **`SL` out.** None: P10 servers keep their own S-lines (ircu2 has them off without netconf `sline.server`).
- **`XQ spam:`/`XR spam:`.** Not sent and not taken: the relay is `iauth:` and `sasl:` only. A held message of a mesh client is
  asked of the spam filter by a directed mesh query, whatever server the client is on.
- **Tests.** `crates/irc/src/server/border/tests/sline.rs` (an `SL` ignored and counted), `crates/sim/tests/p10.rs`
  (`p10_sline_is_ignored`), and the spam filter's flow in `crates/sim/tests/services.rs`.

## Gateway handoff and the link gate

Core keeps the P10 side in the log on one side only (batches apply only from the configured gateway's linking
incarnation; `Partition`, `ServerRestarted` and `NetworkConfig` drop it). That says nothing about the live TCP link:
a gateway cut off from the mesh keeps its link until it acts, and a gateway a new config replaced keeps it until it
applies that config. The invariant is about the links: **at most one gateway holds a live P10 link at any instant**.
Two rules give it, one per way of losing the link.

### Hub lease (isolation)

A gateway may hold its link only while its **hub lease** holds: the Hydra node lease (`node/src/lease.rs`,
`Node::hydra_lease_until`) over the hubs of its current side. A hub confirms the gateway by echoing its beacons (at
once, in a `Frame::Echo` on the link they share, and in its own beacons' `view`; hydra.md "Immediate echo"); the
lease runs `hydra_lease_ms` from the send time of the latest echoed beacon, and `hydra_lease_ms + margin <=
reachability_timeout_ms + partition_settle_ms` (checked by `NodeConfig::validate`), so the lease lapses before any
hub can apply a `Partition` that leaves the gateway out. An isolated gateway therefore closes its link and submits
`P10Op::Squit` of our own numeric on its own side before the far side drops the P10 side: the P10 network sees one
clean `SQUIT` of the mesh, and the mesh never has the P10 side on two sides.

This deviates from IRCu, where a leaf cut off from its hub keeps whatever it links (services included). Here the
mesh's P10 server stays on the side with a hub, or nowhere until the heal.

### Handoff fence (moves)

`P10State::previous_gateways: BTreeMap<ServerId, (Incarnation, Stamp)>` (replicated) records
every gateway a config moved the link away from that is not yet known to have closed its link: per server, its
incarnation as the state knows it (the P10 side's owner if it linked; else the newest incarnation owning a user; else
the lowest one not known to have restarted), and the stamp of the event that moved the link away from it. Each entry
follows its own rules:

- **Set** by `NetworkConfig` when `p10.gateway` changes from A to anything else (another gateway, or no `p10` table),
  also when the state's side already leaves A out and holds every other hub of the config. A side is what its
  branch last agreed on: it may still list a hub that is in fact gone, cut off before the config reached it. That
  hub never applies the config, can rejoin A under the old one and confirm A's lease again, so whether A is cut off
  for good is the link gate's to judge (below), from what the hubs report. The fences of earlier moves stay, so moves
  signed in quick succession fence every old gateway. A config moving the link back to a
  fenced gateway removes the fence on it (and fences the gateway it leaves). The P10 side's drop (`drop_all`) keeps
  the fences.
- **Moved on** by a `ServerRestarted` covering the fenced incarnation: that process, and its link, are gone, but the
  newer incarnation is already running when the restart applies and may hold a state from before the move (it may
  have rejoined on a branch where A is still the gateway), so the entry names the incarnations above the old one,
  with the same stamp.
- **Kept** by a `Partition`, also one whose side holds every hub of the config other than A and not A: for the
  reason above, a hub of that side may not hold the move.
- **Lifted** by `P10HandoffDone { gateway, incarnation, stamp }` (payload 45, rules v1): the configured gateway B
  submits it once the evidence for the fence is lasting (see the link gate below). It applies only from the gateway
  the applied config names, from an incarnation not known to have restarted, and removes A's entry only if it is
  exactly `(incarnation, stamp)`; otherwise it changes nothing (the entry moved on with a restart, a `Merge` re-fenced
  A at its own stamp, or the link moved again). Without it a passed fence would stay, and a later split putting A or
  a hub on the far side would close B's gate again until the heal.
- **Merge.** The candidates are each side's own fences and, at the `Merge`'s stamp, each side config's gateway that
  the merged config no longer names (that side may hold it linked until it applies the `Merge`). A candidate on the
  merged gateway or of a restarted incarnation is dropped (one cut off from every other hub of the merged side is
  kept, as above); the candidates of one server combine to the highest incarnation and the latest stamp. Without a
  stamp (`merge_sides`, no `Merge` event) only the sides' fences carry over. A lift therefore survives a merge only
  when no side brings the fence back: a side that never applied the move fences A at the `Merge`'s stamp (its config
  still names A), and a side that applied it without the lift keeps its entry (B's evidence on one branch says
  nothing about the other's hubs). B submits `P10HandoffDone` again once the merged branch shows the evidence. A
  `P10HandoffDone` placed after a `Merge` lifts the merged entry only if it still matches exactly, which it does only
  when every side's entry is the one B's evidence covered (same incarnation, same stamp): the merge can never reopen a
  window for two live links.

### The link gate

`Node::p10_may_link(now)` (`node/src/node/p10.rs`), with the failing condition from `Node::p10_link_gate`
(`P10LinkGate`), holds when all of:

1. this server is the applied config's `p10.gateway` (else `NoGateway`, "No P10 border configured", or
   `OtherGateway`, "P10 gateway moved");
2. its hub lease holds at `now` (else `NoHub`, "No hub reachable");
2a. the hub lease has held without a lapse for `p10_lease_stable_ms` (else `LeaseSettling`, "Waiting for the hub
   lease to settle"; below);
3. this incarnation has caught up (else `CatchingUp`, "Catching up with the mesh"): its local frontier is past its
   start (the incarnation is the start time in ms), so it holds every config signed before it started. A restarted
   gateway otherwise could link on a state from before a move made while it was down;
4. the handoff fence is passed (else `Handoff`, "P10 gateway handoff in progress"): for every fenced gateway, either
   - it is on this node's side and its current origin (an incarnation no older than the fenced one) sent a usable
     beacon, reporting this node's branch, whose frontier is at or past that fence's stamp. A usable beacon's frontier
     is a stamp below which its sender held every event of its branch, so the old gateway had applied the move and,
     by (1), closed its link; or
   - it is cut off: it is outside this node's side, every other hub of the applied config is on the side, and each of
     those hubs' current origin sent such a beacon (frontier at or past the fence's stamp, from this branch). Every
     hub that could confirm the old gateway's lease then holds the config that moved the link, and so does any
     branch the old gateway shares with one of them later: its lease cannot return under the old config.

   A frontier reported from another branch says nothing about this one (the same config event may not apply there),
   hence the side and branch checks.

**Lifting a passed fence.** The evidence for a fence is **lasting** when every other hub of the applied config is on
the side and has reported the move (from this branch, as above), and the old gateway has reported it too or is
outside the side. The gateway then submits `P10HandoffDone` for that entry (tick step 6a,
`Node::emit_p10_handoff_done`; `Node::p10_fence` judges both passing and lasting), once per entry and branch: a
restart of the gateway, or an entry a `Merge` brought back, gets it submitted again once the evidence holds on the
new branch. Lasting evidence implies the gate passes the fence. The first way alone (the old gateway reported the
move, some hub has not) is not lasting: such a hub may be gone without the move, and could later confirm a
restarted old gateway on a branch where it is still the gateway; with the fence kept, the gate notices (the old
gateway leaves the side, a hub is missing) and closes. Once every hub holds the move, any lease the old gateway gets
again rests on a hub holding it, so its own state holds it as soon as it has caught up (3), and the fence has nothing
left to guard. A fence whose evidence never becomes lasting (a hub of the config gone for good) stays, and the gate
judges it as before.

The border (`irc/src/server/border.rs`) refuses a P10 link with the gate's reason, and after every input closes any
link while the gate is closed. A gateway whose lease lapsed is still the configured border, so its link-down submits
the `Squit` of our numeric; one the config moved has its P10 side dropped by core already. The ircd runtime's dial and
accept gate (`P10Gate::Waiting`) waits for the same gate.

**The move procedure.** Sign a config naming the new gateway. The old gateway applies it and closes its link; its
next beacons report a frontier past the config; the new gateway's gate opens and it dials or accepts. A further move
signed before that waits for every old gateway it fenced, each by its own rule. When the old
gateway is dead, the gate passes its fence once the hubs' `Partition` leaves it out and every other hub has reported
the move applied; when it restarts instead, its new incarnation has to report the move applied. When it is on the far side of a
split, the new gateway waits for the heal: the `Merge` re-fences it at the `Merge`'s stamp until it has applied it.
Once every hub has reported the move, the new gateway lifts the fence, and later splits or restarts of the old
gateway no longer close its gate.

**Lease settling (relink stability).** Condition 2a adds nothing to safety (condition 2 carries it); it keeps a lease
that keeps lapsing from cycling the link. On a path whose round trip is near what the lease tolerates, or that loses
bursts of beacons, the lease can come back for a few seconds at a time, and each return used to be a relink: a
`SQUIT` of the mesh on the P10 side when it lapsed, then a link, a burst both ways, and the next `SQUIT`. The gateway
now waits until the lease has held without a lapse for `p10_lease_stable_ms` (gateway.toml `p10_lease_stable_secs`,
default 15; 0 turns the wait off). `Node::note_hub_lease` keeps `hub_lease_since` on every gateway member (not only
the configured one, so a move to a member whose lease has long held is not delayed) at the end of every input: the
lease can only be extended by an input, so it lapsed in between exactly when an input comes at or after the end
computed at the one before; a lapse shorter than a beacon interval is not missed. A gateway that starts up, and one
whose lease returns after a real outage, wait the same time (the trade: up to 15 s more before the first link). The
time is kept across a hot reload (`hub_lease_since` is part of the serialised node), so an upgrade does not close
the link. `/summary` and `/state` show the state as `p10_link: "lease_settling"`.

**Limits.** A frozen gateway process cannot close its link; its P10 peer's ping timeout ends it. The gate is
evaluated on inputs (the node's heartbeat timers make them periodic), so a lapsed lease is acted on at the next one.

## The soft split and the P10 side

The P10 projection (`ircu3_p10::project`) is built from the state alone: every user in `State::users` is shown to the
tree, whatever the node's visible or shown set. A mesh server cut off by a `Partition` stays in the state as a soft
split (split-semantics.md, "Soft split"): its users are not removed, so the tree sees nothing at stage 1, no `Q` and
no `SQ`. Their removal comes with the `Netsplit` (stage 2, after twice `ping_freq` of silence, or at once after the
server's goodbye at shutdown), and the outbound diff sends their removal then, once (one `SQUIT` of the member's
server in the flat tree, see "Presentation to P10"). A heal within stage 1 shows
the tree nothing at all. The P10 side itself moved from the `Partition` hook to the `Netsplit`: a side without the
border drops the P10 side only when the border's server is named in a `Netsplit` (`apply_p10::partition`).

The gateway's own isolation is separate and unchanged: a gateway that loses its hub lease closes its P10 link within
`hydra_lease_ms` and squits the mesh on its side, and links again only once the lease has held for
`p10_lease_stable_secs` (15 s).

Tests: sim `p10_lag.rs` `p10_sees_a_soft_split_only_at_stage_2` (a 2.5 s stall, a 60 s black hole, 35 % loss and 5 s
latency on a member show the tree no `Q` and no `SQ`; a 200 s black hole shows one `SQ` of the member's server and no
`Q`) and
`the_gateway_waits_for_a_settled_lease_before_it_relinks` (a 4 s stall of the gateway's links: the P10 link closes
and comes back no sooner than 15 s after the lease returned).

## Presentation to P10

The P10 side sees the mesh as a flat tree behind the gateway's server, not as one server. This replaces the single
server of §2 

### Servers

| P10 server | Name | Numeric | Uplink |
| --- | --- | --- | --- |
| the gateway | `p10.name` | `p10.numeric` (N) | the P10 uplink |
| each member that carries users (hub, leaf, service; not a gateway member) | its client-visible name (`NetConfig::client_name`) | N + member id | the gateway |
| the Hydra server | `hydra.<p10.name>` | N + 1023 (`p10::HYDRA_SERVER_OFFSET`) | the gateway |

Every member's server sits directly under the gateway (hop 2 from the P10 uplink): no nesting, so no cascaded
`SQUIT`s. The member servers and the Hydra server announce the `6` flag and the full capacity (`]]]`); the member
servers' description is `project::MEMBER_DESCRIPTION` ("ircu3 mesh server", what mesh clients see for them too), the
Hydra server's `Hydra sessions`; `p10.description` is the gateway's own server's. `ircu3_p10::project::mesh_servers` derives
the set from the replicated state, so every node projects the same tree.

**Why N + 1023 for the Hydra server.** Member ids are chosen by the network's administrator and are commonly small
(hubs from 1, leaves from 101 in the examples). A fixed offset keeps the Hydra server's numeric independent of which
members exist (adding a member or moving the gateway must not move it, or every Hydra session would be renumbered),
and 1023, the last of the 1024 numerics from the gateway's on, stays clear of the low ids networks use. It costs a
constraint: N at most 3072, and no member numbered 1023 that carries users.

**Config checks** (`NetConfig::check`, so at signing and at apply): N + 1023 within 0..=4095; for every member but
gateway members, N + id within 0..=4095, not N (id 0) and not N + 1023; `hydra.<p10.name>` a server name (at most 63
bytes), not a member's name and not an uplink. Gateway members have no server, so their ids are free.

**Collisions at runtime.** Core's `P10Op::Server` refuses a P10 server with the gateway's, a member server's or the
Hydra server's numeric, or the Hydra server's name (members' names were refused already); the border answers such a
`SERVER` line with `SQUIT … :Server exists` before the translator sees it (names) or through the mirror's refusal
(numerics).

### Numnicks

Each mesh user's numnick is replicated: `State::numnicks` (`core/src/numnick.rs`) maps the session to its home, the
member whose server it is on or the Hydra server, and its client numeric there. The server numeric follows from the
home and the config. Every gateway projects the same numnicks, so a handoff introduces every user under the numnick
the old gateway used.

- **Choice.** The client numeric is the first free one in the home, scanning up (and wrapping) from a value derived
  from the `SessionId` (`numnick::first_candidate`: the 128 bits folded to 32, modulo 262144). It depends only on the
  session and the numnicks already held in that home, so it is deterministic; starting at a spread-out value keeps
  two sides of a split from choosing the same numerics and a freed numeric from being handed out again at once.
- **Set** when a user is introduced (`apply_nick::introduce`, home = the event's server), when it becomes a Hydra
  session (`apply_hydra::enable`, home = Hydra), and when a resume moves it (`apply_resume::take`: another member is a
  new home and a new numnick; the same member keeps it). A Hydra promotion keeps the Hydra home and the numnick.
- **Freed** when the user goes (`apply_nick::remove_user`).
- **Merge.** Each user keeps its numnick unless two sides chose the same one in the same home: the side holding the
  P10 link keeps its own (those are what P10 knows), then the others in the merge's order; a user left without one
  gets a free one. The order of sides is the merge's canonical order, so every node computes the same result.
- **Foreign users** have their numerics in `State::p10` and no entry here.
- **Invariant.** `State::validate` (`InvalidState::Numnicks`): exactly the mesh users have a numnick, each in the home
  it belongs on, no numeric twice in a home.
- **Encoding.** `State::numnicks` is the last encoded field of `State`; the frozen state encodings are part of rules version 1.

The border's per-link `NumnickTable` (`crates/p10/src/numnick.rs`) now only records which session each numnick the
peer knows belongs to (the table of the last target it was brought to, `NumnickTable::advance`). It names the users
that left since the last diff (their quit reasons are keyed by session) and lets the translator resolve the peer's
lines about our users. A user that left stays known for `GONE_KEEP_SECS` (60 s) unless its numnick is taken again: the
peer's collision `KILL` of a mesh user often crosses the mesh's own removal of that user by the same collision, and
the `Kill` op it becomes is what closes the user's connection on its server. When
the mesh gave a numnick to another session in between, the diff quits the old user before introducing the new one.
The handover blob's `STATE_FORMAT` is 2: a link carried over in format 1 is closed and dialled again.

### Hydra

A Hydra session is on the Hydra server whatever its primary, so a promotion or a handoff between members changes
nothing on the P10 side. A Hydra user quits on P10 only when the session leaves the gateway's state: it ends, or a
split takes it away from the gateway's side for good (the second stage).

### Splits

P10 sees only the second stage of the two-stage netsplit (split-semantics.md "Soft split"). A member's server is shown
while the member is on the gateway's side (`State::side`, the whole network before any `Partition`) or held by a soft
split (`State::soft_split`): the first stage changes nothing on the P10 side. When the `Netsplit` ends the soft split,
the member leaves the target and the diff sends one `SQUIT <member's server> <link-ts> :Split from the mesh`, which
takes its users with it on the peer (no `QUIT` per user). At the heal its server is introduced again as a netjoin:
`SERVER` as bursting (`J10`), its users (from their server), their memberships as its `BURST`, modes and topics,
then `<server> EB` and
`<server> EA`, so the peer has it neither bursting nor awaiting an ack ("Burst flags" above). A member new to the mesh
is introduced the same way. A member whose server is renamed or renumbered by a config change is squit and
introduced again.

The gateway losing its hub lease or its link, or a config moving the link, still drops the whole mesh from the P10
side with one `SQUIT` of the gateway's server ("Gateway handoff and the link gate").

A P10 operator's `SQUIT` of a member's server or of the Hydra server: the peer has dropped it with its users by the
time the line arrives, and the mirror drops it too; the mesh did not split, so the border diffs again at once and
introduces it again as a netjoin.

### Queries

A `WHOIS` from P10 names a mesh user's own P10 server in `312` (the member's, or the Hydra server). Queries the peer
routes to a member's server or the Hydra server are answered by the border as before, from the gateway's numeric;
numerics in both directions are forwarded as before.
