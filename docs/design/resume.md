# Resume (after Hydra)

`undernet.org/resume` lets a client that lost its connection reconnect, to the same or another server, and take its
old session over in place. Resume is built on the Hydra machinery (hydra.md) and is part of rules version 1.

## Source
- Spec: `../ircv3-specifications`, branch `resume` (fork `MrIron-no/ircv3-specifications`),
  `extensions/resume.md`: `draft/resume-0.6` (SASL before RESUME / `SASL_FIRST`, TLS-only policy guidance, resume batch).
- ircu2 implementation: UndernetIRC/ircu2 PR #95 "Client session resume (via LoC/SASL and draft/resume-0.5)",
  branch `empus:feat/resume` (+3.5k lines, 49 files, open). Same-server, in-memory; **off by default** (`RESUME`
  feature) — matches our opt-in rule; 128-bit id + 256-bit secret token, rotated on every resume, constant-time
  compare; detach on BRB, unexpected transport loss, optionally ping timeout (`RESUME_DETACH_PINGOUT`);
  account-based auto-reattach without a token (`RESUME_AUTO_ACCOUNT`, per-account opt-out flag 0x080); preserves
  user modes, oper privileges/snomask, class limits. **The spec (`draft/resume-0.6`) is authoritative**: PR #95 does not fully follow it, so ircu3 uses the PR
  only for choices the spec leaves open.

## Capability names
Vendor names until the IRCv3 drafts are ratified:
- `undernet.org/resume` (spec name `draft/resume-0.6`)
- `undernet.org/hydra` (see hydra.md)

## What it is
A client that lost its connection reconnects (to the same or **another** server of the network), sends
`RESUME <token>` during registration and takes over its old session in place: others see no QUIT/JOIN. `BRB
<reason>` closes the connection on purpose and holds the session for a window (`BRB <timeout>`), showing the reason
as AWAY meanwhile and as QUIT if the window closes. Replay after `RESUME SUCCESS <oldnick>` is the registration
burst + own modes + per channel JOIN/topic/NAMES, inside a `draft/resume-0.6` batch when `batch` was negotiated.
FAIL codes: INVALID_TOKEN, REGISTRATION_IS_COMPLETED, SASL_FIRST, CANNOT_RESUME, CANNOT_BRB.

## Design

Resume is built on the Hydra machinery, not a second session mechanism. Hydra covers server-side failure (a leaf dies;
another connection carries the session); resume covers client-side failure (network change, sleep, mobile suspend,
a CDN drop where every connection drops at once) and BRB, and serves simple single-connection clients. Resume adds
only a held session with zero attachments for a replicated deadline (deterministic expiry at the same log position
everywhere), and `RESUME <token>` attaching a new primary, possibly on another server, through the same
ownership and generation path as a Hydra promotion.

### Rules version
Resume shares rules version 1 with Hydra: it reuses Hydra's generation fence, session-actor rule, `Partition` step and
merge generation rule. Its payloads are 35 to 38.

### State
`User.resume: Option<ResumeState>` (last field, serde default; `None` for every user that never negotiated the cap):
- `token_hash: [u8; 32]` — blake3 of the session's current resume token (the token never leaves the server that
  issued it);
- `tls: bool` — the connection that owns the token is on TLS (for the TLS-only policy's `CANNOT_RESUME`);
- `hold_ms: u64` — how long the owner's server holds the session when it is held without an explicit deadline (a
  `Partition` or a restart, below); set by the owner from its `[resume] hold_secs`;
- `held: Option<Held>` — the session has **zero attachments** and waits for a `RESUME`: `until_ms` (wall-clock
  deadline), `quit` (the QUIT reason shown if it expires), `brb` (the hold came from `BRB`; it set `away`),
  `prev_away` (the away message `BRB` replaced, restored by a resume), `orphan` (held by a `Partition` or a
  restart, not by its owner: its owner's server is gone or on another side).

### Payloads
- 35 `ResumeToken { session, token_hash: Option<hash>, tls, hold_ms }` — by the owner's server (a session-actor
  event, rule 4); `Some` sets the state's token (a new connection negotiated the cap, or a resume rotated it),
  `None` drops `resume` (`CAP REQ -undernet.org/resume`). Ignored while held.
- 36 `ResumeHold { session, until_ms, quit, away: Option<String> }` — by the owner's server: the session's last
  connection went (BRB, or transport loss); `away` (BRB's reason) becomes the away message, the old one kept in
  `prev_away`. Needs a `resume` state; a second hold changes nothing.
- 37 `ResumeTake { session, old_hash, token_hash, tls }` — **from any member server** (the new owner): the resume.
  Applies when `event.session` carries the current generation (the fence), the session has a `resume` state whose
  `token_hash == old_hash` (two concurrent takes with one token: the first in the total order rotates the hash and
  the second is a no-op), and, when held, `event.stamp.wall_ms < until_ms`; not from an incarnation that has since
  restarted. Effects, as a Hydra promotion: `owner := event.origin`, generation + 1 (every event the old owner made
  before is fenced off), `held := None` (a BRB's away replaced by `prev_away`), the new token's hash and TLS flag; a
  Hydra session's primary becomes `(event.origin, event.seq)` and its standbys go (their servers detach them,
  `acked_servers` stays monotone). An operator keeps `+o`: the grant is replicated.
- 42 `UserAddress { session, host, ip }` — by the new owner right after
  its `ResumeTake` applied (and after a Hydra promotion), when the connection's host or IP differ from the record:
  the user's `host` and `ip` become the connection's, so G-lines, bans and WHOIS see where the user is now; others
  see the host change as any (`CHGHOST`, or IRCu's `QUIT :Registered` and rejoin; nothing under `+x`).
- 47 `UserTlsFingerprint { session, fingerprint: Option<String> }` — rules version 2: by the new owner right after
  its `ResumeTake` applied (and after a Hydra promotion), when the connection's TLS client certificate fingerprint
  differs from the user's: the user's fingerprint (`State::tls_fingerprints`) becomes the connection's (`None` without
  a certificate). Clients see nothing; service members read it (service-members.md). The same event goes just before
  an introduction with a certificate.
- 38 `ResumeExpire { session, reason }` — **from any member server**: applies only to a held session and only when
  `event.stamp.wall_ms >= until_ms`; removes the user as a `UserQuit` would (the irc layer renders `reason`, which
  the emitter copies from `held.quit`).

### Deterministic expiry
Expiry is an event, so it sits at one position of the total order on every node. Apply checks the deadline against
the event's own stamp: `ResumeTake` needs `stamp < until`, `ResumeExpire` needs `stamp >= until`, and the order is by
stamp, so whichever way a take and an expiry race, exactly one applies and every node agrees which. The emitter is
the owner's server when it is visible, else the lowest visible server (the side's leader, as `Partition`); a second
expiry of the same hold is a no-op (the user is gone, or a take bumped the generation and fenced it). The client
layer emits it at the first sweep after the deadline (HLC stamps are never below the local wall clock).

### Splits and restarts (Hydra's split rules)
Resume follows Hydra's split rules (hydra.md): a session migrates only after a leaf failure, never across a hub split.
A session whose owner is on a hub is never cut off by a leaf failure, so only a leaf owner's session is held as an
orphan by a `Partition`; across a hub split the far side removes the session (split QUIT) and nobody can resume it
there until the heal. A hub's restart still holds a resumable session as an orphan, since `ServerRestarted` proves the
old incarnation dead. A resumable Hydra session is held as an orphan only on a side holding its whole domain (the
uplinks its owner declared), like its promotion; a resumable user without Hydra keeps the side-relative leaf failure.
A Hydra primary killed as isolated (`HYDRA DETACHED ISOLATED`) goes through the ordinary close, so without a visible
standby a resumable session is held on its branch rather than quit.

- **Visibility.** `apply::attached` treats a user with a `resume` state as attached everywhere: until the side's
  `Partition` decides, observers keep seeing a resumable session whose owner went out of sight (no QUIT in the
  window), exactly as Hydra keeps a session with an eligible standby on the side.
- **Partition.** For a resumable user (`partition_fate` -> `Orphan`): owner on the side -> as before (an ordinary
  user is kept; a Hydra session follows the Hydra rule). Owner outside the side, after a leaf failure -> the session is
  kept as an *orphan held session* (`held` set if not held, `until = stamp + hold_ms`, `quit = "*.net *.split"`,
  `orphan = true`), resumable on this side; after a hub split it is removed (split QUIT at the Partition). A Hydra
  session first tries a promotion to an eligible standby on the side, and only without one becomes an orphan. At most
  one side of a split keeps every hub of the current side, so at most one side can take over a session whose owner it
  lost; the owner's own side keeps it as usual (it may resume it there too).
- **Resume on the other side = migration.** `ResumeTake` on the side that keeps the hubs bumps the generation; at the merge the
  higher generation wins whole (the Hydra merge rule), so the owner side's stale record and its connection (if any)
  go silently. **Merge, equal generations:** a record held as an orphan loses to the record of a side that did not
  orphan it (the owner's side kept it live, or held it itself), so a short split that nobody resumed across heals to
  the owner's record. A record of a restarted owner incarnation that is held is kept (as `ServerRestarted` keeps it,
  below) instead of being dropped.
- **ServerRestarted.** A resumable session of the dead incarnation that Hydra cannot promote becomes an orphan held
  session (`until = stamp + hold_ms`) instead of being removed: its client can resume it on any server, including
  the restarted one. (Hydra promotes only when the restarted server is a leaf; a hub's restart ends its Hydra
  sessions, except that a resumable one is held as an orphan here.)
- Hydra has no grace period when every connection drops, except when the session has a resume token: the
  primary's server holds the session instead of quitting it (after trying a standby, as before).

### Tokens
Opaque, 64 lowercase hex digits: a keyed blake3 PRF (key: the server's `HydraSeed`, the Hydra token seed carried in
the handover blob) over `(context "ircu3 resume token v1", origin, counter)`. The state holds `blake3(token)`. The
spec's "typical method" (resume id + key) is replaced by a lookup **by hash**: the server hashes the presented token
once and compares it with each resumable session's `token_hash` in constant time (`subtle`), so the token carries no
session id; a 256-bit PRF output gives the spec's ≥ 128-bit strength and the hash reveals nothing (the spec allows
own methods). A token is minted when the cap is ACKed (`RESUME TOKEN <token>`, before or after registration, as the
spec's example shows for the new connection too) and its hash replicated with `ResumeToken` once the connection has
a session; a successful resume makes the **new connection's** token the session's (`ResumeTake.token_hash`), so the
old token is thrown away: rotation on every resume.

### Client protocol (`undernet.org/resume`, spec `draft/resume-0.6`)
- **Cap** offered (`CAP LS`, accepted in `REQ`) only when `[resume] enabled` and, with
  `[resume] tls_only` (default on), the connection is TLS (the spec's TLS policy: no cap, no token on plaintext).
- **`RESUME <token>`** only during registration (`FAIL RESUME REGISTRATION_IS_COMPLETED` after), with the cap
  (`FAIL RESUME CANNOT_RESUME` without); it holds the lines after it until answered. Checks in order: readiness
  (`CANNOT_RESUME`; a node not ready waits), the per-connection attempt limit (`[resume] max_attempts`,
  3, ircu2's `RESUME_MAX_ATTEMPTS`; then `CANNOT_RESUME`), the token (`INVALID_TOKEN`: no session, not visible,
  hold expired), the TLS policy (`CANNOT_RESUME` when the old connection was not TLS), a plaintext connection for a
  session on TLS (`CANNOT_RESUME`, "the session is connected with TLS": `+z` and the `+Z` channels it admits to
  must not outlive TLS; refusing is safer than clearing `+z`, which IRCu never does),
  an operator's session (a replicated grant) needs SASL as the session's
  account whatever `sasl_first` says (`SASL_FIRST` without a login, `INVALID_TOKEN` as another account,
  `CANNOT_RESUME` for a session without an account). With `[resume]
  sasl_first` a session that has an account needs the new connection logged in (`SASL_FIRST`), and a logged-in
  connection whose account differs gets `INVALID_TOKEN` (so a token's validity for another account is not
  revealed); without the policy a SASL login on the new connection is disregarded. Then the admission a
  registration passes (G-lines, `[[client]]` blocks with their password, class and `maxlinks`), with the session's
  user name and realname and the new connection's host and address, refused with the same lines (`465`, `ERROR`;
  a held session stays held). Then `ResumeTake`; on success
  `RESUME SUCCESS <oldnick>`, registration completes, and the replay follows; a refusal by the node answers
  `INVALID_TOKEN` (the take lost a race) or `CANNOT_RESUME`.
- **Replay** in the spec's order: the registration burst as for a new client (`001`–`005`, LUSERS, MOTD or `422`),
  `MODE <nick> +<modes>` from the client itself if it has modes (every mode `221` lists: the replicated ones such as
  `+z`, `+x`, `+d` and the connection's own such as `+o`, `+s`), then per channel the client's `JOIN`, `332`/`333`
  if a topic is set, `353`/`366` (the view flush's diff from the empty view, which renders exactly that). With
  `batch` negotiated all of it after `RESUME SUCCESS` is inside one `draft/resume-0.6` batch, closed after the
  view burst (`server/label.rs`); without it the same lines come without batch framing, as the spec requires.
- **Old connection.** A connection whose session was resumed elsewhere (its server no longer owns it, or a newer
  connection here took it) is closed without a QUIT (`ERROR :Closing Link: … (Session resumed)`); others see nothing.
- **`BRB <reason>`** (registered, with a token): `ResumeHold` with `until = now + [resume] brb_secs` and the reason
  as away; once created `BRB <secs>` and the connection closes without a QUIT. Without the cap or with resume off:
  `FAIL BRB CANNOT_BRB`. On expiry others see `QUIT :Quit: <reason>`.
- **Holds on disconnect** (the spec allows treating a disconnection without QUIT as BRB): a registered connection
  with a token that goes without `QUIT` is held for `[resume] hold_secs` (60, ircu2's `RESUME_TIMEOUT` default; 1..=3600) when
  `[resume] hold_on_disconnect` (on) covers it: socket close or error always, ping timeout only with
  `hold_on_ping_timeout` (on, ircu2's `RESUME_DETACH_PINGOUT`). Excess flood, kills, G-lines, registration and SASL
  failures quit as before. On expiry others see the close reason as the QUIT. (Flood control: no
  hold after `Excess Flood` whatever ended the throttle, its duration, hard cap or caps; a SendQ overflow quits
  `Max sendQ exceeded` and is not held either, where it used to look like a lost socket. A throttled connection
  is never ping-timed out, so it cannot reach the ping-timeout hold while paused.)
- **Expiry** of a held session is emitted by the client layer's sweep (above).
- **Operators.** Operator status is replicated and survives a resume. An `OPER` grant whose `[[oper]]` entry lists
  `cert_sha256` stays only if the resuming connection presents one of those certificates; otherwise it is dropped after
  the replay (`:<server> MODE <nick> :-o`). The entry is the resuming server's entry of the grant's name
  (authoritative on the server that gave the grant; a stand-in on another; none: the grant cannot be verified and is
  dropped). The replay's `MODE` line shows the modes as they are now.
- **Hydra.** A Hydra session whose primary drops with no eligible standby is held (when it has a resume token), and
  `BRB` on a primary holds the session even with standbys: a held session is never promoted (core
  `apply_hydra::promotable`), so its standbys stay attached and keep mirroring but cannot take over or hand it off.
  A `RESUME` makes the new connection the primary at the next generation; `HYDRA SESSION <sid> <gen> <attach-id>`
  (as at the start of a session), `HYDRA PRIMARY <gen>`, the new `HYDRA TOKEN` and `HYDRA SERVERS` (only if it
  negotiated `undernet.org/hydra`: without the cap it sees no `HYDRA` line) are not part of the replay and follow the
  end of the resume batch, untagged. `HYDRA SESSION` is the very first line after `BATCH -<ref>`, nothing between
  them (no queued delivery, `PING` or notice; hydra.md "Starting a session", "Resume"): a client decides from that
  line whether it resumed a Hydra session. Every standby is detached (`HYDRA
  DETACHED REMOVED`), one on the resuming server too; expiry of the hold ends the session (`HYDRA DETACHED
  SESSION_ENDED` to the standbys). A connection that began a `HYDRA ATTACH` cannot `RESUME` (`CANNOT_RESUME`), and
  one with a `RESUME` outstanding (or a registration started) gets `462` for `HYDRA ATTACH`. Reconcile does not hand off or
  quit a held session's missing primary, and where it would quit a session whose primary connection is missing (a
  promotion to a standby whose connection went too) it holds a resumable one instead. Every connection with the cap
  gets a token, but only the primary's is replicated: a standby promoted to primary submits its own token, which
  becomes the session's.
- **Logging.** Every resume is a server notice (`SNO_CONNEXIT`, with `CONNEXIT_NOTICES`) naming the old and new
  addresses where known, and counted in `ServerCounters::resumes`.

### Config (`node.toml` `[resume]`, per node; off by default per the opt-in rule)
`enabled = false`, `tls_only = true`, `sasl_first = false`, `hold_secs = 60`, `brb_secs = 60`,
`hold_on_disconnect = true`, `hold_on_ping_timeout = true`, `max_attempts = 3`.

### Not built
Account-based auto-reattach without a token (ircu2's
`RESUME_AUTO_ACCOUNT`, not in the spec); relaxing `SASL_FIRST` while services are split (our SASL is per node, so it
never is); ban checks of the new address (a spec "may"); MONITOR and metadata replay (not implemented in ircu3).
