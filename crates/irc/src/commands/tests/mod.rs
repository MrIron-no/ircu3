//! Shared test harnesses of the command tests, one per former command group, and the tests that span several
//! commands (visibility, split-hidden users, server notices, …). Each command's own tests live next to it
//! (`<command>/tests.rs`).
//!
//! - [`channel`]: a `Server` around a real single-member `Node`, driven over client bytes (JOIN, PART, KICK, TOPIC,
//!   INVITE, MODE, QUIT).
//! - [`user`]: the same with a peer link (NICK, AWAY, user MODE, PRIVMSG, NOTICE, TAGMSG).
//! - [`oper`]: the same with oper blocks (OPER, WALLOPS, operator user modes, server notices).
//! - [`query`]: the same with peers, splits and head-in-sand (WHO, WHOIS, WHOWAS, NAMES, LIST, MOTD, LUSERS, ISON,
//!   USERHOST, VERSION, MAP, LINKS, ADMIN, INFO, TIME, HELP, remote INVITE).
//!
//! The dispatch tests below check [`super::COMMANDS`].

mod auth_limits;
mod botmode;
mod chanmodes;
pub(crate) mod channel;
mod handover_fixture;
pub(crate) mod oper;
pub(crate) mod query;
mod reload_notices;
mod service_oper;
mod stubs;
mod umodes;
pub(crate) mod user;

use super::{COMMANDS, find, mode};
use crate::line::{IrcLine, parse};

fn line(s: &str) -> IrcLine {
    parse(s.as_bytes()).expect("line")
}

/// The channel commands are in the table, and MODE sends a channel target (or none: `461`) to the channel MODE and
/// a nick to the user MODE. The table is sorted, each command once.
#[test]
fn handles_only_its_commands_and_channel_modes() {
    for c in ["JOIN", "PART", "KICK", "TOPIC", "INVITE", "MODE"] {
        assert!(find(c).is_some(), "{c}");
    }
    assert!(
        mode::is_user_target(&line("MODE alice +i")),
        "a nick target is a user mode change"
    );
    assert!(!mode::is_user_target(&line("MODE #c")));
    assert!(
        !mode::is_user_target(&line("MODE")),
        "461 is answered by the channel MODE"
    );
    assert!(find("FOO").is_none());
    let names: Vec<&str> = COMMANDS.iter().map(|(name, _)| *name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(names, sorted);
}

/// The user commands are in the table; a channel MODE is not a user MODE.
#[test]
fn other_commands_are_not_claimed() {
    for c in ["NICK", "AWAY", "PRIVMSG", "NOTICE", "TAGMSG"] {
        assert!(find(c).is_some(), "{c}");
    }
    for raw in ["MODE #c +m", "MODE #c"] {
        assert!(!mode::is_user_target(&line(raw)), "{raw}");
    }
    assert!(mode::is_user_target(&line("MODE alice")));
}
