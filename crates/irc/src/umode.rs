//! User modes: a port of IRCu's `set_user_mode` (`s_user.c` 1024-1300) for every user
//! mode of `userModeList` but `O` (`o i w s d k g r R x z I c`; operator classes removed local operators, so `O` is
//! unknown: `501`), the `221`/`send_umode` mode strings, and what the change replicates.
//!
//! A user's modes live in the replicated state (`User::invisible`, `User::umodes`, `User::oper`) and change by
//! `UserMode` events of the owner's server, which enforces here what a client may set itself (apply only checks the
//! network-wide invariants). The exceptions are kept per connection (`crate::oper::LocalModes`):
//! `s` and its server notice mask (server notices are derived per node), and a copy of the operator grant (`w`
//! and `g` are replicated and mirrored there, for WALLOPS and the notices that still read them).
//!
//! What a client may do (IRCu's defaults):
//! - `i w d R I c` freely; `g` and newly `s` only as an operator (`HIS_DEBUG_OPER_ONLY`, `HIS_SNOTICES_OPER_ONLY`);
//!   `+s <mask>` as [`crate::oper::set_user_mode`].
//! - `+x` only while the network has `HOST_HIDING` (`hide_hostmask`: the flag is not set otherwise); there is no `-x`.
//! - `k` (channel service) cannot be set, only dropped; `+r <account>` consumes its word and does nothing (there is
//!   no `-r`); `+z` consumes the next word (IRCu's TLS fingerprint, `FEAT_NETWORK_FEATURES`) and `z` never changes.
//! - `o` only by `OPER` or services (silently dropped); `-o` drops it and the operator-only notice bits (a `Deoper`).
//! - Unknown letters answer `501` each.
//! - `B` (IRCv3 bot mode,; not an IRCu mode) freely, but only while the network has `features.bot_mode`
//!   (`ircu3_core::rules::features`); otherwise it is unknown (`501`), as IRCu knows no `B`.

use std::collections::BTreeMap;

use ircu3_core::event::{Event, Payload, UserModeChange};
use ircu3_core::ids::SessionId;
use ircu3_core::state::{User, UserModes};

use crate::line::IrcLine;
use crate::numeric;
use crate::oper::LocalModes;
use crate::snomask::{
    SNO_ALL, SNO_DEFAULT, SNO_OPER, SNO_OPERDEFAULT, SNO_USER, is_snomask, make_snomask,
};

/// One user's mode flags, as `221` lists them (`r` is never listed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub oper: bool,
    pub invisible: bool,
    pub wallops: bool,
    pub servnotice: bool,
    pub deaf: bool,
    pub chserv: bool,
    pub debug: bool,
    pub block_unauth: bool,
    pub hidden_host: bool,
    pub tls: bool,
    pub hide_idle: bool,
    pub common_chans: bool,
    /// `+B`, IRCv3 bot mode.
    pub bot: bool,
}

impl Flags {
    /// The flags of `user` (the replicated modes) with what the connection keeps in `local` (`s`; `o`, `w` and `g`
    /// are set if either has them).
    pub fn of(user: &User, local: &LocalModes) -> Flags {
        let m = &user.umodes;
        Flags {
            oper: user.shows_oper() || local.is_oper(),
            invisible: user.invisible,
            wallops: m.wallops || local.wallops,
            servnotice: local.servnotice,
            deaf: m.deaf,
            chserv: m.chserv,
            debug: m.debug || local.debug,
            block_unauth: m.block_unauth,
            hidden_host: m.hidden_host,
            tls: m.tls,
            hide_idle: m.hide_idle,
            common_chans: m.common_chans,
            bot: user.bot,
        }
    }

    /// The replicated user modes these flags set (`User::umodes`; `i`, `o` and `s` are not among them).
    pub fn replicated(&self) -> UserModes {
        UserModes {
            wallops: self.wallops,
            deaf: self.deaf,
            chserv: self.chserv,
            debug: self.debug,
            block_unauth: self.block_unauth,
            hidden_host: self.hidden_host,
            tls: self.tls,
            hide_idle: self.hide_idle,
            common_chans: self.common_chans,
            // Only a service member introduces a pseudo-user with it; a client's `+o` is an operator grant.
            pseudo_oper: false,
        }
    }

    /// IRCu `IsAnOper`.
    pub fn any_oper(&self) -> bool {
        self.oper
    }

    /// `(letter, set)` in IRCu's `userModeList` order, without `O` and `r`, then ircu3's `B`.
    fn list(&self) -> [(char, bool); 13] {
        [
            ('o', self.oper),
            ('i', self.invisible),
            ('w', self.wallops),
            ('s', self.servnotice),
            ('d', self.deaf),
            ('k', self.chserv),
            ('g', self.debug),
            ('R', self.block_unauth),
            ('x', self.hidden_host),
            ('z', self.tls),
            ('I', self.hide_idle),
            ('c', self.common_chans),
            ('B', self.bot),
        ]
    }

    /// `221`'s mode string (`s_user.c` 1044-1052): `+` and every set mode.
    pub fn to_mode_string(&self) -> String {
        std::iter::once('+')
            .chain(self.list().iter().filter(|(_, on)| *on).map(|(c, _)| *c))
            .collect()
    }
}

/// IRCu `send_umode` (`ALL_UMODES`): the changes from `before` to `after` in list order, the sign written whenever it
/// switches (`+wx-i`); empty if nothing changed. From all-clear flags it is the registration's mode line.
pub fn umode_change(before: &Flags, after: &Flags) -> String {
    let mut out = String::new();
    let mut sign = None;
    for ((c, was), (_, is)) in before.list().into_iter().zip(after.list()) {
        if was == is {
            continue;
        }
        if sign != Some(is) {
            out.push(if is { '+' } else { '-' });
            sign = Some(is);
        }
        out.push(c);
    }
    out
}

/// `:<prefix> MODE <me> :<change>`: a user mode change as its owner sees it (`send_umode`).
pub fn mode_line(prefix: String, me: &str, change: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(prefix),
        command: "MODE".to_string(),
        params: vec![me.to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, change);
    line
}

/// The replicated changes from `before` to `after` (`UserMode` changes, in list order): `i w d k g R x I c B`. `o`
/// (`OPER`), `s` (per connection) and `z` (fixed at introduction) are not among them, nor `-x`.
pub fn replicated_changes(before: &Flags, after: &Flags) -> Vec<UserModeChange> {
    type Change = fn(bool) -> UserModeChange;
    let table: [(bool, bool, Change); 10] = [
        (before.invisible, after.invisible, |on| {
            UserModeChange::Invisible { on }
        }),
        (before.wallops, after.wallops, |on| {
            UserModeChange::Wallops { on }
        }),
        (before.deaf, after.deaf, |on| UserModeChange::Deaf { on }),
        (before.chserv, after.chserv, |on| UserModeChange::ChServ {
            on,
        }),
        (before.debug, after.debug, |on| UserModeChange::Debug { on }),
        (before.block_unauth, after.block_unauth, |on| {
            UserModeChange::BlockUnauth { on }
        }),
        // No `-x`: only the change to set.
        (
            before.hidden_host,
            before.hidden_host || after.hidden_host,
            |on| UserModeChange::HiddenHost { on },
        ),
        (before.hide_idle, after.hide_idle, |on| {
            UserModeChange::HideIdle { on }
        }),
        (before.common_chans, after.common_chans, |on| {
            UserModeChange::CommonChans { on }
        }),
        (before.bot, after.bot, |on| UserModeChange::Bot { on }),
    ];
    table
        .into_iter()
        .filter(|(was, is, _)| was != is)
        .map(|(_, is, change)| change(is))
        .collect()
}

/// Host-change hints for the view diff (renders them: IRCu's `hide_hostmask` 954-995 sends a `QUIT:Registered`
/// and a rejoin with the modes, or `CHGHOST` to clients with that cap): the sessions among `events` whose displayed
/// host (`ircu3_core::rules::displayed_host`) may have changed, by a `UserMode` with `+x` or a `UserAccount`, with
/// the last such event's wall time. Whether it did change is the shown host against the state's.
pub fn host_change_hints(events: &[Event]) -> BTreeMap<SessionId, u64> {
    let mut hints = BTreeMap::new();
    for e in events {
        let session = match &e.payload {
            Payload::UserMode { session, changes }
                if changes.contains(&UserModeChange::HiddenHost { on: true }) =>
            {
                *session
            }
            Payload::UserAccount { session, .. } => *session,
            _ => continue,
        };
        hints.insert(session, e.stamp.wall_ms);
    }
    hints
}

/// What [`set_user_mode`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub after: Flags,
    /// The server notice mask.
    pub snomask: u32,
    /// Letters answered with `501`, in order.
    pub unknown: Vec<char>,
    /// Send `008` (a mask was given and the result is not empty).
    pub show_snomask: bool,
}

/// The user modes only an operator may newly set (IRCu's `HIS_SNOTICES_OPER_ONLY` and `HIS_DEBUG_OPER_ONLY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperOnly {
    /// `+s` (`HIS_SNOTICES_OPER_ONLY`).
    pub snotices: bool,
    /// `+g` (`HIS_DEBUG_OPER_ONLY`).
    pub debug: bool,
}

impl OperOnly {
    /// IRCu's defaults: both.
    pub const IRCU: OperOnly = OperOnly {
        snotices: true,
        debug: true,
    };
}

/// IRCu `set_user_mode` for a local client: `words` are the mode words after the nick (`+xs`, `1024`,
/// `-w`, …), applied to `before` and the current mask `snomask`. A word that looks like a mask ([`is_snomask`]) right
/// after the word holding an `s` is that `s`'s mask; `+r` and `+z` consume the next word. `host_hiding` is the
/// network's `HOST_HIDING` (`rules::settings`), `bot_mode` its `features.bot_mode` (`B` is a mode only with it),
/// `oper_only` this server's head-in-sand settings for `+s` and `+g`.
pub fn set_user_mode(
    before: Flags,
    snomask: u32,
    words: &[String],
    host_hiding: bool,
    bot_mode: bool,
    oper_only: OperOnly,
) -> Outcome {
    let mut f = before;
    let mut tmpmask = snomask;
    let mut stored = snomask;
    let mut given = false;
    let mut unknown = Vec::new();
    let mut adding = true;
    let mut do_host_hiding = false;
    let mut p = 0;
    while p < words.len() {
        let word = words[p].clone();
        for c in word.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                's' => {
                    match words.get(p + 1).filter(|w| is_snomask(w)) {
                        Some(arg) => {
                            given = true;
                            tmpmask = make_snomask(tmpmask, arg, adding);
                            p += 1;
                            tmpmask &= if f.any_oper() { SNO_ALL } else { SNO_USER };
                        }
                        None => {
                            tmpmask = match (adding, f.any_oper()) {
                                (false, _) => 0,
                                (true, true) => SNO_OPERDEFAULT,
                                (true, false) => SNO_DEFAULT,
                            };
                        }
                    }
                    f.servnotice = tmpmask != 0;
                }
                'w' => f.wallops = adding,
                'o' => {
                    if adding {
                        f.oper = true;
                    } else {
                        f.oper = false;
                        tmpmask = stored & !SNO_OPER;
                    }
                }
                'i' => f.invisible = adding,
                'd' => f.deaf = adding,
                'R' => f.block_unauth = adding,
                'k' => f.chserv = adding,
                'g' => f.debug = adding,
                'x' => do_host_hiding |= adding,
                'r' => {
                    // `+r <account>`: the account is a server's to set; the word is consumed. There is no `-r`.
                    if adding && p + 1 < words.len() {
                        p += 1;
                    }
                }
                'z' => {
                    // `+z [<fingerprint>]`: a server's; the word is consumed (`FEAT_NETWORK_FEATURES`). No `-z`.
                    if adding {
                        f.tls = true;
                        if p + 1 < words.len() {
                            p += 1;
                        }
                    }
                }
                'I' => f.hide_idle = adding,
                'c' => f.common_chans = adding,
                'B' if bot_mode => f.bot = adding,
                c => unknown.push(c),
            }
        }
        p += 1;
    }
    // A client cannot make itself an operator, a channel service, or change `z`.
    f.oper &= before.oper;
    f.chserv &= before.chserv;
    f.tls = before.tls;
    // `s_user.c` 1218-1226: HIS_SNOTICES_OPER_ONLY, HIS_DEBUG_OPER_ONLY; WALLOPS_OPER_ONLY is off.
    if oper_only.snotices && !f.any_oper() && !before.servnotice {
        f.servnotice = false;
        stored = 0;
    }
    if oper_only.debug && !f.any_oper() && !before.debug {
        f.debug = false;
    }
    let limit = if f.any_oper() { SNO_ALL } else { SNO_USER };
    let mut show_snomask = false;
    if f.servnotice {
        if tmpmask != stored {
            stored = tmpmask & limit;
        }
        show_snomask = stored != 0 && given;
    } else {
        stored = 0;
    }
    // `hide_hostmask` (FLAG_HIDDENHOST): only with HOST_HIDING; never cleared.
    if do_host_hiding && host_hiding {
        f.hidden_host = true;
    }
    Outcome {
        after: f,
        snomask: stored,
        unknown,
        show_snomask,
    }
}

/// The flags `USER`'s mode parameter asks for at registration (`m_user.c`: a decimal number, bit 8 `+i` and bit 4
/// `+w`, or a `+` mode string through `set_user_mode`), starting from `tls` alone (`+z` of a TLS connection).
///
/// `B` is not taken here (`UserIntroduce` carries IRCu's modes only): a bot sets `+B` after registering.
pub fn registration_flags(mode: &str, tls: bool, host_hiding: bool) -> Flags {
    let start = Flags {
        tls,
        ..Flags::default()
    };
    let words: Vec<String> = if !mode.is_empty() && mode.bytes().all(|b| b.is_ascii_digit()) {
        // `strtoul` saturates: a number too large for a `u64` has every bit.
        let bits = mode.parse::<u64>().unwrap_or(u64::MAX);
        let mut letters = String::from("+");
        if bits & 8 != 0 {
            letters.push('i');
        }
        if bits & 4 != 0 {
            letters.push('w');
        }
        vec![letters]
    } else if mode.starts_with('+') {
        vec![mode.to_string()]
    } else {
        Vec::new()
    };
    let mut out = set_user_mode(start, 0, &words, host_hiding, false, OperOnly::IRCU).after;
    // No snomask at registration: `+s` is refused to non-operators anyway.
    out.servnotice = false;
    out
}

#[cfg(test)]
mod tests;
