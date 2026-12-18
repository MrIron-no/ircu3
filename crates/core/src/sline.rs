//! S-lines (ircu2's spam filter, `include/sline.h`, `ircd/sline.c`, `ircd/m_sline.c`): regex patterns over message
//! text, set by the network's spam filter, matched on the sender's server.
//!
//! - **Config.** The signed config's `[sline]` table ([`SlineConfig`], `NetConfig::sline`) turns S-lines on and holds
//!   the hold timeout settings (ircu2's netconf `sline.hold_timeout`, `sline.hold_timeout_block`). Without the table
//!   S-lines are off (ircu2's `sline_is_enabled`): nothing is matched and no pattern is accepted. The spam filter is
//!   the service member whose `[[service]]` grant holds the `sline` scope (`service::spam_filter`; at most one).
//! - **State.** The patterns are replicated (`State::slines`) as [`Sline`] records keyed by the pattern
//!   (case-sensitive, ircu2's `sline_find` compares with `strcmp`). Only the spam filter sets them, as its server's
//!   act (`ServiceAct::Sline`, applied by [`apply`]). An `SL` from the P10 side is ignored: there is no P10 spam
//!   filter.
//! - **Matching** (the regex, the hold queue, the verdict) is the irc layer's (`ircu3_irc::sline`), on the sender's
//!   own server: core only keeps the records.

use serde::{Deserialize, Serialize};

use crate::hlc::Stamp;
use crate::state::State;

/// ircu2 `SLINELEN` (`include/ircd_defs.h`): a pattern must be shorter (`sline_add` refuses `strlen >= SLINELEN`).
pub const SLINELEN: usize = 470;
/// ircu2's netconf `sline.hold_timeout` default (`ircd_netconf.c` 80), in seconds.
pub const DEFAULT_HOLD_TIMEOUT: u32 = 60;
/// The longest `hold_timeout` the signed config may set, in seconds.
pub const MAX_HOLD_TIMEOUT: u32 = 3600;

/// The `[sline]` table of the signed network config: S-lines are on, with these hold settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlineConfig {
    /// ircu2 `sline.hold_timeout`: seconds a held message waits for the verdict (1 to [`MAX_HOLD_TIMEOUT`]).
    #[serde(default = "default_hold_timeout")]
    pub hold_timeout: u32,
    /// ircu2 `sline.hold_timeout_block` (default on): a held message without a verdict in time is blocked (`401`/`404`
    /// to the sender) rather than delivered.
    #[serde(default = "default_true")]
    pub hold_timeout_block: bool,
}

fn default_hold_timeout() -> u32 {
    DEFAULT_HOLD_TIMEOUT
}

fn default_true() -> bool {
    true
}

impl SlineConfig {
    /// What `NetConfig::check` asks of the table: a timeout in range.
    pub fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_HOLD_TIMEOUT).contains(&self.hold_timeout) {
            return Err("sline hold_timeout out of range");
        }
        Ok(())
    }
}

impl Default for SlineConfig {
    fn default() -> SlineConfig {
        SlineConfig {
            hold_timeout: DEFAULT_HOLD_TIMEOUT,
            hold_timeout_block: true,
        }
    }
}

/// ircu2's message type flags (`sl_msgtype_t`): which messages an S-line matches.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SlineTypes(pub u8);

impl SlineTypes {
    /// `SLINE_PRIVATE` (`P`): private messages (PRIVMSG, NOTICE, TAGMSG to a user).
    pub const PRIVATE: SlineTypes = SlineTypes(0x01);
    /// `SLINE_CHANNEL` (`C`): channel messages (PRIVMSG, NOTICE, TAGMSG, WALLCHOPS, WALLVOICES).
    pub const CHANNEL: SlineTypes = SlineTypes(0x02);
    /// `SLINE_PART` (`L`): part reasons.
    pub const PART: SlineTypes = SlineTypes(0x04);
    /// `SLINE_QUIT` (`Q`): quit reasons.
    pub const QUIT: SlineTypes = SlineTypes(0x08);
    /// `SLINE_ALL` (`A`).
    pub const ALL: SlineTypes = SlineTypes(0x0f);

    /// `ms_sline`'s type parse (`m_sline.c` 137-155): `A` is all (and ends the parse), `P`, `C`, `L`, `Q` add their
    /// bit; any other letter is a protocol violation (`None`). An empty string is no type at all (ircu2 accepts it,
    /// and such an S-line matches nothing).
    pub fn parse(letters: &str) -> Option<SlineTypes> {
        let mut bits = 0u8;
        for c in letters.chars() {
            match c {
                'A' => return Some(SlineTypes(bits | Self::ALL.0)),
                'P' => bits |= Self::PRIVATE.0,
                'C' => bits |= Self::CHANNEL.0,
                'L' => bits |= Self::PART.0,
                'Q' => bits |= Self::QUIT.0,
                _ => return None,
            }
        }
        Some(SlineTypes(bits))
    }

    /// ircu2 `sline_flags_to_string`: `A` for all, else the letters in `PCLQ` order, `U` for none.
    pub fn letters(self) -> String {
        if self.0 & Self::ALL.0 == Self::ALL.0 {
            return "A".into();
        }
        let s: String = [
            (Self::PRIVATE, 'P'),
            (Self::CHANNEL, 'C'),
            (Self::PART, 'L'),
            (Self::QUIT, 'Q'),
        ]
        .iter()
        .filter(|(t, _)| self.has(*t))
        .map(|(_, c)| *c)
        .collect();
        if s.is_empty() { "U".into() } else { s }
    }

    /// Any bit of `t` is set (ircu2's `sl_msgtype & msg_type`).
    pub fn has(self, t: SlineTypes) -> bool {
        self.0 & t.0 != 0
    }
}

/// One S-line, as ircu2's `struct Sline` without the node-local parts (the compiled regex, `SLINE_INVALID`, the hit
/// count: the irc layer's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sline {
    /// The POSIX extended regular expression (the map key too).
    pub pattern: String,
    /// `SLINE_ACTIVE`: `+` or `-` of the last `SL`.
    pub active: bool,
    /// `sl_lastmod`: the stamp of the act that set this version; a later stamp replaces it. `STATS s` shows its
    /// seconds.
    pub lastmod: Stamp,
    /// `sl_expire`: Unix seconds after which the record is gone; 0 never.
    pub expire: u64,
    pub types: SlineTypes,
    /// The server that set it last, by its client-facing name (ircu2's notices name it).
    pub set_by: String,
}

/// A pattern ircu2 would store (`ms_sline`: non-empty; `sline_add`: shorter than [`SLINELEN`]) and that fits a line:
/// no NUL, CR or LF.
pub fn pattern_ok(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() < SLINELEN
        && !pattern.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

/// The record still exists at wall time `now_ms`: ircu2 frees an S-line once `sl_expire > 0 && sl_expire < TStime()`
/// (`sline.c` `sline_check_pattern`, `sline_burst`).
pub fn alive(s: &Sline, now_ms: u64) -> bool {
    s.expire == 0 || s.expire >= now_ms / 1000
}

/// The record matches messages of `t` at wall time `now_ms` (active, alive, of the type). Whether its regex compiled
/// is the matcher's business.
pub fn in_force(s: &Sline, t: SlineTypes, now_ms: u64) -> bool {
    s.active && s.types.has(t) && alive(s, now_ms)
}

/// What an S-line act changes, after its sender was checked: ircu2's `ms_sline` from the lookup on (`m_sline.c`
/// 158-196). Records past their expiry at `now_ms` go first (ircu2 frees them lazily; the state does at each change).
/// An existing record changes only when `lastmod` is later and something differs (its state, types or expiry); a new
/// one is added when its pattern is one ircu2 would store. There is no limit on the number of records, as in ircu2.
/// `true` when the state changed.
pub fn apply(state: &mut State, now_ms: u64, given: Sline) -> bool {
    state.slines.retain(|_, s| alive(s, now_ms));
    match state.slines.get_mut(&given.pattern) {
        Some(cur) => {
            if cur.lastmod >= given.lastmod
                || (cur.active == given.active
                    && cur.types == given.types
                    && cur.expire == given.expire)
            {
                return false;
            }
            *cur = given;
            true
        }
        None => {
            if !pattern_ok(&given.pattern) {
                return false;
            }
            state.slines.insert(given.pattern.clone(), given);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{Incarnation, ServerId};

    fn stamp(secs: u64) -> Stamp {
        Stamp {
            wall_ms: secs * 1000,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        }
    }

    fn sl(pattern: &str, lastmod: u64) -> Sline {
        Sline {
            pattern: pattern.into(),
            active: true,
            lastmod: stamp(lastmod),
            expire: 0,
            types: SlineTypes::ALL,
            set_by: "spam.example.net".into(),
        }
    }

    #[test]
    fn types_parse_and_render_as_ircu2() {
        assert_eq!(SlineTypes::parse("A"), Some(SlineTypes::ALL));
        assert_eq!(SlineTypes::parse("PA"), Some(SlineTypes::ALL));
        // `A` ends the parse: what follows is not checked (`break` in `ms_sline`).
        assert_eq!(SlineTypes::parse("AX"), Some(SlineTypes::ALL));
        assert_eq!(SlineTypes::parse("PC"), Some(SlineTypes(0x03)));
        assert_eq!(SlineTypes::parse("LQ"), Some(SlineTypes(0x0c)));
        assert_eq!(SlineTypes::parse(""), Some(SlineTypes(0)));
        assert_eq!(SlineTypes::parse("PX"), None);
        assert_eq!(SlineTypes::parse("p"), None);
        assert_eq!(SlineTypes(0x0f).letters(), "A");
        assert_eq!(SlineTypes(0x03).letters(), "PC");
        assert_eq!(SlineTypes(0x0a).letters(), "CQ");
        assert_eq!(SlineTypes(0).letters(), "U");
        assert!(SlineTypes::ALL.has(SlineTypes::PART));
        assert!(!SlineTypes::PRIVATE.has(SlineTypes::CHANNEL));
    }

    #[test]
    fn config_check() {
        let mut c = SlineConfig {
            hold_timeout: 60,
            hold_timeout_block: true,
        };
        assert_eq!(c.check(), Ok(()));
        c.hold_timeout = 0;
        assert!(c.check().is_err());
        c.hold_timeout = MAX_HOLD_TIMEOUT + 1;
        assert!(c.check().is_err());
        let parsed: SlineConfig = toml_like("{}");
        assert_eq!(parsed, SlineConfig::default());
        assert_eq!(parsed.hold_timeout, DEFAULT_HOLD_TIMEOUT);
        assert!(parsed.hold_timeout_block);
        assert!(serde_json::from_str::<SlineConfig>(r#"{"server":"spam.example.net"}"#).is_err());
    }

    fn toml_like(json: &str) -> SlineConfig {
        serde_json::from_str(json).expect("parses")
    }

    #[test]
    fn patterns_ok() {
        assert!(pattern_ok("buy (cheap|free) [a-z]+"));
        assert!(!pattern_ok(""));
        assert!(pattern_ok(&"x".repeat(SLINELEN - 1)));
        assert!(!pattern_ok(&"x".repeat(SLINELEN)));
        assert!(!pattern_ok("a\nb"));
    }

    #[test]
    fn expiry_is_ircu2s() {
        let mut s = sl("x", 1);
        assert!(alive(&s, u64::MAX));
        s.expire = 100;
        assert!(alive(&s, 100_000));
        assert!(alive(&s, 100_999));
        assert!(!alive(&s, 101_000));
        assert!(in_force(&s, SlineTypes::QUIT, 50_000));
        s.active = false;
        assert!(!in_force(&s, SlineTypes::QUIT, 50_000));
        s.active = true;
        s.types = SlineTypes::PRIVATE;
        assert!(!in_force(&s, SlineTypes::CHANNEL, 50_000));
    }

    /// `ms_sline` 158-196: a later `lastmod` with a change replaces, an earlier or equal or unchanged one is ignored;
    /// expired records go; there is no ceiling.
    #[test]
    fn apply_follows_ms_sline() {
        let mut st = State::default();
        assert!(apply(&mut st, 0, sl("a+", 10)));
        assert!(!apply(&mut st, 0, sl("a+", 10)), "equal lastmod");
        let mut older = sl("a+", 9);
        older.active = false;
        assert!(!apply(&mut st, 0, older), "older lastmod");
        assert!(!apply(&mut st, 0, sl("a+", 11)), "nothing changes");
        assert_eq!(st.slines["a+"].lastmod, stamp(10));
        let mut off = sl("a+", 12);
        off.active = false;
        assert!(apply(&mut st, 0, off));
        assert!(!st.slines["a+"].active);
        // Patterns are case-sensitive keys.
        assert!(apply(&mut st, 0, sl("A+", 1)));
        assert_eq!(st.slines.len(), 2);
        // An expired record goes at the next change.
        let mut exp = sl("e", 1);
        exp.expire = 5;
        assert!(apply(&mut st, 0, exp));
        assert!(apply(&mut st, 6_000, sl("z", 1)));
        assert!(!st.slines.contains_key("e"));
        assert!(!apply(&mut st, 0, sl("", 1)), "empty pattern");
        let before = st.slines.len();
        for i in 0..5000 {
            assert!(apply(&mut st, 0, sl(&format!("p{i}"), 1)));
        }
        assert_eq!(st.slines.len(), before + 5000);
        let mut change = sl("a+", 20);
        change.types = SlineTypes::QUIT;
        assert!(apply(&mut st, 0, change), "existing records still change");
    }
}
