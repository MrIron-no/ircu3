//! Registration checks: iauthd-c's `iauth_xquery` module (with its open PR #2,
//! "Verify") built into the server, sans-IO. The checks come from the signed network config
//! (`ircu3_core::regcheck::RegCheck`); this module holds the reply grammar, one connection's checks as a state
//! machine, and the per-check counters `STATS` shows. The server glue (when checks fire, the transport, timers,
//! the hot-reload handover) is `server/regcheck.rs`.
//!
//! **Semantics** (iauthd-c `iauth_xquery.c`, `iauth_core.c`):
//! - Every enabled check fires once per connection, in parallel: a `wait_for_sasl` one when registration is ready
//!   (after DNS, ident, `WEBIRC` and `CAP END`, so the SASL account is known), any other one as soon as nick, user and
//!   the lookups are in. Nothing is sent twice (iauthd-c's `sent_mask`).
//! - `NICK <nick>` (ircu2 PR #97's iauth `f`, honoured only with `[registration] forced_nick`): the client registers
//!   with `<nick>` and may no longer change its nick before that; the check keeps waiting for its final reply. A
//!   forced nick that cannot be used (missing, not valid, juped or in use) leaves the client waiting, as PR #97's
//!   `AR_IAUTH_NEEDS_NICK`: the check holds registration, even after its `OK`, until a usable forced nick is
//!   applied, and may send another `NICK` meanwhile (after its `OK`, only a `NICK` of it is heard).
//! - Replies: `OK [text]` releases the check (`text` is told to the client as `NOTICE AUTH :*** <text>`, except for
//!   `dronecheck`, where iauthd-c reads it as an account stamp, which ircu3 ignores: accounts come from SASL only);
//!   `NO <reason>` rejects the client at once with `reason` (`Access denied` when empty, as ircu2's `iauth_cmd_kill`);
//!   `MORE <text>` tells the client and keeps holding (a `verify` check's hold becomes hard); `AGAIN <text>` tells the
//!   client. Anything else is ignored (iauthd-c logs "Unexpected XR reply").
//! - A check whose server cannot be asked is unreachable: `on_unreachable = "accept"` releases it (iauthd-c's
//!   unlinked `dronecheck`/`verify`), `"reject"` rejects the client.
//! - Timeout: a soft hold is released `timeout_ms` after it was sent (iauthd-c's iauth timeout clears soft holds); a
//!   hard hold (`hold = "hard"`, or a `verify` after `MORE`) waits for a reply, the registration timeout being the
//!   limit. A timeout is counted once.
//!   A check waiting for a usable forced nick times out the same way.
//! - The client registers once every check is settled: released (and not waiting for a forced nick), accepted as
//!   unreachable, or a soft hold timed out.

use std::collections::BTreeMap;

use ircu3_core::ids::ServerId;
use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_node::io::RequestId;
use serde::{Deserialize, Serialize};

use crate::line::IrcLine;

/// The reason a client is rejected with when a check's server cannot be asked and the check says `reject`.
pub const REASON_UNREACHABLE: &str = "Registration check unavailable, try again later";
/// iauthd-c's `NO` without a reason (ircu2 `iauth_cmd_kill`'s default).
pub const REASON_DEFAULT_NO: &str = "Access denied";

/// A reply of a check server, in iauthd-c's grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckReply {
    /// `OK` or `OK <text>`.
    Ok(Option<String>),
    /// `NO <reason>` (the reason may be empty).
    No(String),
    /// `MORE <text>`.
    More(String),
    /// `AGAIN <text>`.
    Again(String),
    /// `NICK <nick>`: force the client's nick (ircu2 PR #97's iauth `f`); empty when the reply names none.
    Nick(String),
}

impl CheckReply {
    /// Parses a reply as iauthd-c's `iauth_xquery_x_reply` matches it: `OK` alone or followed by a space, and `NO `,
    /// `MORE `, `AGAIN ` with their space; `NICK` alone or followed by a space (its first word is the nick, as
    /// ircu2 PR #97's `f` reads its first parameter); anything else is `None` (ignored).
    pub fn parse(text: &str) -> Option<CheckReply> {
        if text == "OK" {
            return Some(CheckReply::Ok(None));
        }
        if let Some(rest) = text.strip_prefix("OK ") {
            return Some(CheckReply::Ok(Some(rest.to_string())));
        }
        if let Some(rest) = text.strip_prefix("NO ") {
            return Some(CheckReply::No(rest.to_string()));
        }
        if let Some(rest) = text.strip_prefix("MORE ") {
            return Some(CheckReply::More(rest.to_string()));
        }
        if let Some(rest) = text.strip_prefix("AGAIN ") {
            return Some(CheckReply::Again(rest.to_string()));
        }
        if text == "NICK" {
            return Some(CheckReply::Nick(String::new()));
        }
        if let Some(rest) = text.strip_prefix("NICK ") {
            let nick = rest.split(' ').find(|w| !w.is_empty()).unwrap_or_default();
            return Some(CheckReply::Nick(nick.to_string()));
        }
        None
    }

    /// The reply ends the check (the asked server will send nothing more that matters).
    pub fn is_final(&self) -> bool {
        matches!(self, CheckReply::Ok(_) | CheckReply::No(_))
    }
}

/// `NOTICE AUTH :*** <text>`, raw as ircu2's `iauth_cmd_challenge` sends it (`sendrawto_one`).
pub fn auth_notice(text: &str) -> IrcLine {
    let mut line = IrcLine {
        command: "NOTICE".to_string(),
        params: vec!["AUTH".to_string()],
        ..IrcLine::default()
    };
    crate::numeric::push_text(&mut line, &format!("*** {text}"));
    line
}

/// Where a check's replies come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Route {
    /// Nobody could be asked (no such server, no P10 border): the check was unreachable when it fired, and no reply
    /// counts. Read as `Border` from the state of older builds, where the P10 border asked for its own clients; the
    /// border now runs on a gateway member, which takes no clients.
    #[serde(alias = "Border")]
    Unreachable,
    /// The P10 border member `border` asked for us (`RemoteRequest::Iauth`): only its frames count.
    Remote { border: ServerId },
    /// service-members.md: the check's server is the service member `member`, asked directly
    /// (`RemoteRequest::Iauth` to it): only its frames count.
    Service { member: ServerId },
}

/// Where a fired check is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Sent, no final reply yet.
    Waiting,
    /// `OK`, or accepted as unreachable.
    Released,
}

/// One check fired for one connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRun {
    /// The check's name in the signed config.
    pub name: String,
    pub kind: CheckKind,
    /// The server asked.
    pub server: String,
    /// Names the query to the border and its replies (unique per server).
    pub key: u64,
    pub route: Route,
    /// The query frame to the border awaiting its acknowledgement (a [`Route::Remote`] check).
    #[serde(default)]
    pub ack: Option<RequestId>,
    pub hold: CheckHold,
    pub on_unreachable: OnUnreachable,
    /// A `verify` check's `MORE` made the hold hard.
    #[serde(default)]
    pub escalated: bool,
    pub status: Status,
    /// When (monotonic ns) a soft hold times out.
    pub deadline: u64,
    /// The timeout passed (counted once).
    #[serde(default)]
    pub timed_out: bool,
    /// A nick this check forced could not be used: it holds registration until a usable forced nick is applied
    /// (ircu2 PR #97's `AR_IAUTH_NEEDS_NICK`), whatever its status.
    #[serde(default)]
    pub nick_wanted: bool,
}

impl CheckRun {
    /// The check holds registration until a reply (never released by its timeout).
    pub fn hard(&self) -> bool {
        self.hold == CheckHold::Hard || self.escalated
    }

    /// The check no longer holds registration.
    pub fn settled(&self) -> bool {
        (self.status == Status::Released && !self.nick_wanted) || (self.timed_out && !self.hard())
    }

    /// The check still holds registration, waiting for a reply or for a usable forced nick.
    fn holding(&self) -> bool {
        self.status == Status::Waiting || self.nick_wanted
    }
}

/// The checks of one connection while it registers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnChecks {
    pub runs: Vec<CheckRun>,
    /// Checks considered so far, by name (fired, skipped as disabled, or unreachable at once): never again.
    #[serde(default)]
    pub considered: Vec<String>,
    /// Registration was ready and every check was considered: only the runs hold it now.
    #[serde(default)]
    pub ready: bool,
}

/// What a reply or an event asks the server to do for the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send the client `NOTICE AUTH :*** <text>`.
    Notice(String),
    /// Close the client with this reason.
    Reject(String),
    /// A `NICK` reply of the check `key`: force the client's nick (if the server allows it, `[registration]
    /// forced_nick`); the server then reports [`ConnChecks::nick_applied`] or [`ConnChecks::nick_failed`].
    ForceNick { key: u64, nick: String },
}

impl ConnChecks {
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty() && self.considered.is_empty() && !self.ready
    }

    /// The check named `name` was considered.
    pub fn considered(&self, name: &str) -> bool {
        self.considered.iter().any(|n| n == name)
    }

    pub fn run_mut(&mut self, key: u64) -> Option<&mut CheckRun> {
        self.runs.iter_mut().find(|r| r.key == key)
    }

    /// Every check fired at registration time and none holds registration any more.
    pub fn settled(&self) -> bool {
        self.ready && self.runs.iter().all(CheckRun::settled)
    }

    /// The reply `text` of the check `key`: what to tell or do; the counters in `stats`. A reply for no waiting
    /// check, or a reply that does not parse, changes nothing; after its `OK`, a check waiting for a usable forced
    /// nick is heard only for `NICK` (PR #97 answers anything else with `E Done`).
    pub fn on_reply(&mut self, key: u64, text: &str, stats: &mut CheckStatsMap) -> Vec<Action> {
        let Some(run) = self.run_mut(key) else {
            return Vec::new();
        };
        if !run.holding() {
            return Vec::new();
        }
        let Some(reply) = CheckReply::parse(text) else {
            return Vec::new();
        };
        if run.status != Status::Waiting && !matches!(reply, CheckReply::Nick(_)) {
            return Vec::new();
        }
        let st = stats.entry(run.name.clone()).or_default();
        match reply {
            CheckReply::Ok(text) => {
                st.ok += 1;
                run.status = Status::Released;
                match text {
                    Some(t) if run.kind != CheckKind::Dronecheck && !t.is_empty() => {
                        vec![Action::Notice(t)]
                    }
                    _ => Vec::new(),
                }
            }
            CheckReply::No(reason) => {
                st.no += 1;
                let reason = if reason.is_empty() {
                    REASON_DEFAULT_NO.to_string()
                } else {
                    reason
                };
                vec![Action::Reject(reason)]
            }
            CheckReply::More(text) => {
                st.more += 1;
                if run.kind == CheckKind::Verify {
                    run.escalated = true;
                }
                vec![Action::Notice(text)]
            }
            CheckReply::Again(text) => {
                st.again += 1;
                vec![Action::Notice(text)]
            }
            CheckReply::Nick(nick) => vec![Action::ForceNick { key, nick }],
        }
    }

    /// The nick check `key` forced could not be used: the check holds registration until a usable one is applied.
    pub fn nick_failed(&mut self, key: u64) {
        if let Some(run) = self.run_mut(key) {
            run.nick_wanted = true;
        }
    }

    /// A forced nick was applied: no check waits for one any more.
    pub fn nick_applied(&mut self) {
        for run in &mut self.runs {
            run.nick_wanted = false;
        }
    }

    /// The check `key` cannot be asked (no route, refused or lost on the way to the border, the border has no such
    /// server linked): released or the client rejected, as its `on_unreachable` says.
    pub fn on_unreachable(&mut self, key: u64, stats: &mut CheckStatsMap) -> Vec<Action> {
        let Some(run) = self.run_mut(key) else {
            return Vec::new();
        };
        if run.status != Status::Waiting {
            return Vec::new();
        }
        stats.entry(run.name.clone()).or_default().unreachable += 1;
        match run.on_unreachable {
            OnUnreachable::Accept => {
                run.status = Status::Released;
                Vec::new()
            }
            OnUnreachable::Reject => vec![Action::Reject(REASON_UNREACHABLE.to_string())],
        }
    }

    /// Time passed: soft holds past their deadline time out (counted once).
    pub fn on_time(&mut self, now: u64, stats: &mut CheckStatsMap) {
        for run in &mut self.runs {
            if run.holding() && !run.timed_out && now >= run.deadline {
                run.timed_out = true;
                stats.entry(run.name.clone()).or_default().timeout += 1;
            }
        }
    }

    /// The earliest deadline still to come, for the server's wake-up.
    pub fn next_deadline(&self) -> Option<u64> {
        self.runs
            .iter()
            .filter(|r| r.holding() && !r.timed_out)
            .map(|r| r.deadline)
            .min()
    }
}

/// One check's counters (iauthd-c's `iauth_xquery` stats, with ircu3's outcomes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStats {
    /// Queries sent.
    pub sent: u64,
    pub ok: u64,
    pub no: u64,
    pub more: u64,
    pub again: u64,
    /// Soft or hard holds that timed out.
    pub timeout: u64,
    /// Checks whose server could not be asked.
    pub unreachable: u64,
    /// Connections the check did not run for because this node disables it.
    pub disabled: u64,
}

/// Counters per check name.
pub type CheckStatsMap = BTreeMap<String, CheckStats>;

/// A check as this server runs it: the signed check and whether this node disables it.
pub fn enabled<'a>(checks: &'a [RegCheck], disabled: &[String]) -> Vec<(&'a RegCheck, bool)> {
    checks
        .iter()
        .map(|c| (c, !disabled.iter().any(|d| d == &c.name)))
        .collect()
}

#[cfg(test)]
mod tests;
