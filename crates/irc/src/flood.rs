//! IRCu's local client flood limits, sans-IO: the clock is passed in, in whole seconds (IRCu's `CurrentTime`).
//!
//! - **Target changes** ([`Targets`], IRCu `s_user.c` `check_target_limit`/`add_target`): a client remembers its
//!   [`MAXTARGETS`] most recent targets (users it messaged or invited, `+n` channels it messaged, channels it joined).
//!   A new target costs one free target; one is regained every [`TARGET_DELAY`] seconds, up to `MAXTARGETS`. A new
//!   connection starts with [`STARTTARGETS`]. Without a free target the target is refused, with
//!   `439 ERR_TARGETTOOFAST` while the client is less than `TARGET_DELAY + 8` seconds in debt (each refusal adds two
//!   seconds of debt; deeper in debt it is refused silently, so a flood cannot make the server flood replies). A user
//!   who messages a local client becomes one of that client's recent targets, in the second part of the list
//!   ([`RESERVEDTARGETS`]), so replies cost nothing.
//! - **Nick changes** ([`NickDelay`], IRCu `s_user.c` `set_nick_name`): one per [`NICK_DELAY`] seconds, with one extra
//!   immediately after a quiet minute; a change refused with `438 ERR_NICKTOOFAST` adds two seconds.
//! - **Input lag** ([`penalty`], IRCu `parse.c`/`s_bsd.c`): a client's lines wait in its receive queue and are
//!   processed while its lag (`since` ahead of now) is under [`MAX_LAG`] seconds. Each line adds
//!   `2 + params/120 + tags/512` seconds; receiving data brings a lagging-behind `since` up to now. So a burst of five
//!   lines is answered at once, then about one line per two seconds.
//! - **State changes** ([`state_penalty`], not IRCu's): a line that makes several replicated state changes adds half
//!   a second of lag for each after the first, once it ran.
//! - **Receive-queue flood** ([`recvq_flood`], IRCu `CLIENT_FLOOD`/`CLIENT_TAG_FLOOD`): after each read, more than
//!   the class's `maxflood` bytes of unprocessed message bodies, or more than `client_tag_flood` bytes of unprocessed
//!   tag sections, close the connection with [`REASON_EXCESS_FLOOD`] (`[flood] overflow = "kill"`, IRCu), or by
//!   default pause reading it until the queue drained to half (the throttle), with
//!   `Excess Flood` past [`hard_cap`], after `throttle_max_secs` or past the server's throttle caps. A class whose
//!   `maxflood` exceeds `CLIENT_FLOOD` has no input lag (IRCu `ExemptThrottle`). Operators are charged the lag of
//!   every command but [`oper_uncharged`]'s (IRCu `parse.c` 985).
//!
//! These limits are per connection and local to this server: they are not mesh state.

use ircu3_core::encoding::hash_bytes;
use ircu3_core::ids::SessionId;
use serde::{Deserialize, Serialize};

use crate::line::IrcLine;
use crate::numeric;

/// Recent targets remembered per client (IRCu `MAXTARGETS`).
pub const MAXTARGETS: usize = 20;
/// Free targets of a new connection (IRCu `STARTTARGETS`).
pub const STARTTARGETS: i64 = 10;
/// Index where targets that messaged the client are recorded (IRCu `RESERVEDTARGETS`).
pub const RESERVEDTARGETS: usize = 12;
/// Seconds per regained free target (IRCu `TARGET_DELAY`).
pub const TARGET_DELAY: i64 = 128;
/// Seconds between nick changes (IRCu `NICK_DELAY`).
pub const NICK_DELAY: i64 = 30;

/// Lines are processed while the client's lag is under this many seconds (IRCu `s_bsd.c` `read_packet`).
pub const MAX_LAG: i64 = 10;
/// Close reason of a client over its receive-queue limits (IRCu).
pub const REASON_EXCESS_FLOOD: &str = "Excess Flood";
/// Close reason of a client whose SendQ overflowed (IRCu `send.c` 241-246, `dead_link`).
pub const REASON_MAX_SENDQ: &str = "Max sendQ exceeded";
/// The most bytes a host reads from a client socket at once (the ircd's read buffer).
pub const CLIENT_READ_BUF: usize = 16 * 1024;

/// The hard receive-queue cap of a throttled connection: its class `limit` plus two reads. Reading stops when the
/// queue goes over `limit`, but a read in flight and one already handed to the server may still arrive; anything
/// beyond that slack means the host ignored the gate, and the connection is closed `Excess Flood`.
pub const fn hard_cap(limit: usize) -> usize {
    limit.saturating_add(2 * CLIENT_READ_BUF)
}

/// IRCu `parse.c` 985: `cli_since` grows for every command of a non-operator, and for an operator's `MFLG_SLOW`
/// commands. The commands IRCu's table has without `MFLG_SLOW` (`GLINE`, `SLINE`, `CAP`, `AUTHENTICATE`, `CONFIG`)
/// cost an operator nothing.
pub fn oper_uncharged(command: &str) -> bool {
    ["GLINE", "SLINE", "CAP", "AUTHENTICATE", "CONFIG"]
        .iter()
        .any(|c| command.eq_ignore_ascii_case(c))
}

/// `438 ERR_NICKTOOFAST`.
pub const ERR_NICKTOOFAST: &str = "438";
/// `439 ERR_TARGETTOOFAST`.
pub const ERR_TARGETTOOFAST: &str = "439";

/// Whole seconds of a monotonic nanosecond clock (IRCu works in seconds).
pub fn secs(mono_ns: u64) -> i64 {
    i64::try_from(mono_ns / 1_000_000_000).unwrap_or(i64::MAX)
}

/// A target's identity in [`Targets`]: a hash of the user's session or of the casefolded channel name. Never 0, which
/// marks an empty slot. (IRCu hashes the target's pointer to one byte; a wider hash avoids most false hits.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TargetKey(u64);

impl TargetKey {
    pub fn user(session: SessionId) -> TargetKey {
        let mut bytes = vec![b'u'];
        bytes.extend_from_slice(&session.0.to_be_bytes());
        TargetKey::hashed(&bytes)
    }

    /// `folded`: the casefolded channel name.
    pub fn channel(folded: &str) -> TargetKey {
        let mut bytes = vec![b'c'];
        bytes.extend_from_slice(folded.as_bytes());
        TargetKey::hashed(&bytes)
    }

    fn hashed(bytes: &[u8]) -> TargetKey {
        let h = hash_bytes(bytes);
        let mut first = [0u8; 8];
        first.copy_from_slice(&h[..8]);
        TargetKey(u64::from_be_bytes(first).max(1))
    }
}

/// The outcome of [`Targets::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetCheck {
    /// Allowed (a recent target, a free one, or an invited channel).
    Allowed,
    /// Refused: answer `439` with this many seconds to wait.
    TooFast { wait: i64 },
    /// Refused silently.
    Refused,
}

/// A client's recent targets and the time of its next free target (IRCu `con_targets`, `con_nexttarget`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Targets {
    /// Most recent first; 0 is an empty slot.
    recent: [u64; MAXTARGETS],
    next_target: i64,
}

impl Targets {
    /// A new connection at `now`: [`STARTTARGETS`] free targets (IRCu `make_client`).
    pub fn at_connect(now: i64) -> Targets {
        Targets::with_next_target(now - TARGET_DELAY * (STARTTARGETS - 1))
    }

    pub fn with_next_target(next_target: i64) -> Targets {
        Targets {
            recent: [0; MAXTARGETS],
            next_target,
        }
    }

    pub fn next_target(&self) -> i64 {
        self.next_target
    }

    pub fn set_next_target(&mut self, next_target: i64) {
        self.next_target = next_target;
    }

    /// The recent-target slots (IRCu copies them to and from the IP registry).
    pub fn recent(&self) -> [u64; MAXTARGETS] {
        self.recent
    }

    pub fn set_recent(&mut self, recent: [u64; MAXTARGETS]) {
        self.recent = recent;
    }

    /// Free targets at `now`: whole [`TARGET_DELAY`]s since the next free target, plus that one (IRCu
    /// `ip_registry_disconnect`), 0 while in debt.
    pub fn free_at(&self, now: i64) -> i64 {
        if self.next_target < now {
            (now - self.next_target) / TARGET_DELAY + 1
        } else {
            0
        }
    }

    /// IRCu `check_target_limit`: may the client send to (or join) `key` at `now`? `invited`: a channel the client is
    /// invited to costs no target when none is free.
    pub fn check(&mut self, key: TargetKey, now: i64, invited: bool) -> TargetCheck {
        self.check_int(key, now, invited, true)
    }

    /// IRCu `check_target_limit_quiet`: [`Targets::check`] for a caller that goes ahead either way (a JOIN with
    /// `JOIN_TARGET` off): a refusal is never [`TargetCheck::TooFast`] and adds no penalty.
    pub fn check_quiet(&mut self, key: TargetKey, now: i64, invited: bool) -> TargetCheck {
        self.check_int(key, now, invited, false)
    }

    /// IRCu `check_target_limit_int`; `report`: a refusal close to the next free target is `TooFast` (`439`) and
    /// costs two more seconds.
    fn check_int(&mut self, key: TargetKey, now: i64, invited: bool, report: bool) -> TargetCheck {
        let hash = key.0;
        if let Some(i) = self.recent.iter().position(|&t| t == hash) {
            self.recent[..=i].rotate_right(1);
            return TargetCheck::Allowed;
        }
        if now < self.next_target {
            if invited {
                return TargetCheck::Allowed;
            }
            if report && self.next_target - now < TARGET_DELAY + 8 {
                // No server flooding: every reply costs two more seconds.
                self.next_target += 2;
                return TargetCheck::TooFast {
                    wait: self.next_target - now,
                };
            }
            return TargetCheck::Refused;
        }
        self.next_target += TARGET_DELAY;
        let floor = now - TARGET_DELAY * (MAXTARGETS as i64 - 1);
        if self.next_target < floor {
            self.next_target = floor;
        }
        self.recent.rotate_right(1);
        self.recent[0] = hash;
        TargetCheck::Allowed
    }

    /// IRCu `add_target`: `key` messaged this client; replying to it costs no free target.
    pub fn add(&mut self, key: TargetKey) {
        if self.recent.contains(&key.0) {
            return;
        }
        self.recent[RESERVEDTARGETS..].rotate_right(1);
        self.recent[RESERVEDTARGETS] = key.0;
    }

    /// Would a new target be refused at `now`? (No side effects; IRCu `m_quit` reads `cli_nexttarget` the same way.)
    pub fn delayed(&self, pending: i64, now: i64) -> bool {
        pending > 0 && self.next_target + TARGET_DELAY * pending > now
    }
}

/// When a client may next change its nick (IRCu `con_nextnick`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NickDelay {
    next_nick: i64,
}

impl NickDelay {
    /// A new connection at `now` (IRCu `make_client`).
    pub fn at_connect(now: i64) -> NickDelay {
        NickDelay {
            next_nick: now - NICK_DELAY,
        }
    }

    /// May the registered client change its nick at `now`? `Err(wait)`: refused, answer `438` with `wait` seconds.
    pub fn check(&mut self, now: i64) -> Result<(), i64> {
        if now < self.next_nick {
            self.next_nick += 2;
            return Err(self.next_nick - now);
        }
        // One change per NICK_DELAY, but at most one extra in a row.
        self.next_nick += NICK_DELAY;
        if self.next_nick < now {
            self.next_nick = now;
        }
        Ok(())
    }
}

/// IRCu `dbuf_flood_length`: `(body, tags)` bytes of unprocessed input. A line's tag section (from a leading `@`
/// through the space after it) counts as tags, everything else (line terminators included) as body; an unfinished
/// tag section counts as tags.
pub fn recvq_flood(buf: &[u8]) -> (usize, usize) {
    let mut body = 0;
    let mut at_line_start = true;
    let mut in_tags = false;
    for &c in buf {
        if at_line_start {
            at_line_start = false;
            if c == b'@' {
                in_tags = true;
                continue;
            }
            in_tags = false;
        }
        if in_tags {
            if c == b' ' {
                in_tags = false;
            } else if c == b'\r' || c == b'\n' {
                in_tags = false;
                at_line_start = true;
            }
            continue;
        }
        body += 1;
        if c == b'\r' || c == b'\n' {
            at_line_start = true;
        }
    }
    (body, buf.len() - body)
}

/// The lag of a line's state changes besides its own: half a second for each
/// replicated state change after the first (`JOIN #a,#b,…`, `JOIN 0`, `PART`, `KICK` with several targets), rounded up.
/// IRCu charges a line the same whatever it does; a mesh event costs every server a log entry for good, so a line
/// that makes many is charged for them.
pub fn state_penalty(changes: u64) -> i64 {
    i64::try_from(changes.saturating_sub(1).div_ceil(2)).unwrap_or(i64::MAX)
}

/// IRCu `parse_client`: the lag one line adds, `2 + params/120 + tags/512` seconds. `line` is the raw line without
/// its terminator; `params` is the length of everything after the command and the space following it (the command's
/// length when it has no parameters), `tags` the length of the tag section through its trailing space.
pub fn penalty(line: &[u8]) -> i64 {
    let mut rest = line;
    while let [b' ', tail @ ..] = rest {
        rest = tail;
    }
    let mut tags = 0;
    if rest.first() == Some(&b'@') {
        tags = rest
            .iter()
            .position(|&b| b == b' ')
            .map_or(rest.len(), |i| i + 1);
        rest = &rest[tags..];
    }
    while let [b' ', tail @ ..] = rest {
        rest = tail;
    }
    if rest.first() == Some(&b':') {
        let end = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        rest = &rest[end..];
        while let [b' ', tail @ ..] = rest {
            rest = tail;
        }
    }
    let params = match rest.iter().position(|&b| b == b' ') {
        Some(i) => rest.len() - i - 1,
        None => rest.len(),
    };
    2 + i64::try_from(params / 120 + tags / 512).unwrap_or(i64::MAX - 2)
}

/// `439 <target> :Target change too fast. Please wait <wait> seconds.`
pub fn err_targettoofast(server: &str, nick: &str, target: &str, wait: i64) -> IrcLine {
    too_fast(server, ERR_TARGETTOOFAST, nick, target, "Target", wait)
}

/// `438 <nick> :Nick change too fast. Please wait <wait> seconds.`
pub fn err_nicktoofast(server: &str, nick: &str, wanted: &str, wait: i64) -> IrcLine {
    too_fast(server, ERR_NICKTOOFAST, nick, wanted, "Nick", wait)
}

fn too_fast(server: &str, code: &str, nick: &str, token: &str, what: &str, wait: i64) -> IrcLine {
    let mut line = numeric::numeric(server, code, nick, vec![token.to_string()]);
    numeric::push_text(
        &mut line,
        &format!("{what} change too fast. Please wait {wait} seconds."),
    );
    line
}

#[cfg(test)]
mod tests;
