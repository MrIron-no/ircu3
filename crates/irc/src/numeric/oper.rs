//! Operator numerics: `481` and those of the operator commands of (PRIVS, KILL, REHASH, SET/GET/RESET, STATS,
//! TRACE, CLOSE, OPMODE/CLEARMODE), worded as IRCu's `s_err.c`.

use super::*;

pub const ERR_NOPRIVILEGES: &str = "481";
pub const RPL_PRIVS: &str = "270";
pub const ERR_CANTKILLSERVER: &str = "483";
pub const ERR_ISCHANSERVICE: &str = "484";
pub const RPL_REHASHING: &str = "382";
pub const RPL_FEATURE: &str = "284";
pub const ERR_NOFEATURE: &str = "493";
pub const ERR_BADFEATVALUE: &str = "494";
pub const ERR_DISABLED: &str = "517";
pub const RPL_TRACELINK: &str = "200";
pub const RPL_TRACEUNKNOWN: &str = "203";
pub const RPL_TRACEOPERATOR: &str = "204";
pub const RPL_TRACEUSER: &str = "205";
pub const RPL_TRACESERVER: &str = "206";
pub const RPL_TRACECLASS: &str = "209";
pub const RPL_TRACEEND: &str = "262";
pub const RPL_STATSLINKINFO: &str = "211";
pub const RPL_STATSCOMMANDS: &str = "212";
pub const RPL_STATSCLINE: &str = "213";
pub const RPL_STATSILINE: &str = "215";
pub const RPL_STATSKLINE: &str = "216";
pub const RPL_STATSYLINE: &str = "218";
pub const RPL_ENDOFSTATS: &str = "219";
pub const RPL_STATSWLINE: &str = "220";
pub const RPL_STATSJLINE: &str = "222";
pub const RPL_STATSFLINE: &str = "238";
/// ircu2's `RPL_STATSSLINE` (Undernet extension, `STATS s`).
pub const RPL_STATSSLINE: &str = "240";
pub const RPL_STATSUPTIME: &str = "242";
pub const RPL_STATSOLINE: &str = "243";
pub const RPL_STATSGLINE: &str = "247";
pub const RPL_STATSDEBUG: &str = "249";
pub const RPL_STATSCONN: &str = "250";
pub const RPL_CLOSING: &str = "362";
pub const RPL_CLOSEEND: &str = "363";

/// 481 `:Permission Denied: Insufficient privileges`.
pub fn err_noprivileges(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        ERR_NOPRIVILEGES,
        nick,
        &[],
        "Permission Denied: Insufficient privileges",
    )
}

/// A reply whose IRCu format has no `:` (`Oper %s %s %ld`, `K %s@%s "%s" "%s" 0 0`): `body` split at spaces into
/// tokens, so the wire line is IRCu's. A token the checked format refuses (a middle one starting with `:`) makes the
/// line be dropped rather than sent wrong.
pub fn raw_reply(server: &str, code: &str, nick: &str, body: &str) -> IrcLine {
    let tokens = body
        .split(' ')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    tokens_only(server, code, nick, tokens)
}

/// A reply with tokens and free text (`<tokens…> :<text>`), for the codes above.
pub fn text_reply(server: &str, code: &str, nick: &str, tokens: &[&str], text: &str) -> IrcLine {
    with_text(server, code, nick, tokens, text)
}

/// 270 `<nick> :<privileges>` (IRCu `client_report_privs`), split over as many lines as fit; one line when empty.
pub fn rpl_privs(server: &str, nick: &str, target: &str, privs: &[String]) -> Vec<IrcLine> {
    packed(server, RPL_PRIVS, nick, &[target], privs, false, true)
}

/// 483 `:You cant kill a server!`.
pub fn err_cantkillserver(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        ERR_CANTKILLSERVER,
        nick,
        &[],
        "You cant kill a server!",
    )
}

/// 484 `<command> <nick> :Cannot kill, kick or deop a network service`.
pub fn err_ischanservice(server: &str, nick: &str, command: &str, target: &str) -> IrcLine {
    with_text(
        server,
        ERR_ISCHANSERVICE,
        nick,
        &[command, target],
        "Cannot kill, kick or deop a network service",
    )
}

/// 382 `<file> :Rehashing`.
pub fn rpl_rehashing(server: &str, nick: &str, file: &str) -> IrcLine {
    with_text(server, RPL_REHASHING, nick, &[file], "Rehashing")
}

/// 284 `:<text>` (IRCu sends it `SND_EXPLICIT`).
pub fn rpl_feature(server: &str, nick: &str, text: &str) -> IrcLine {
    with_text(server, RPL_FEATURE, nick, &[], text)
}

/// 493 `<feature> :No such feature`.
pub fn err_nofeature(server: &str, nick: &str, feature: &str) -> IrcLine {
    with_text(server, ERR_NOFEATURE, nick, &[feature], "No such feature")
}

/// 494 `<value> :Bad value for feature <feature>`.
pub fn err_badfeatvalue(server: &str, nick: &str, value: &str, feature: &str) -> IrcLine {
    with_text(
        server,
        ERR_BADFEATVALUE,
        nick,
        &[value],
        &format!("Bad value for feature {feature}"),
    )
}

/// 517 `<command> :Command disabled.`.
pub fn err_disabled(server: &str, nick: &str, command: &str) -> IrcLine {
    with_text(server, ERR_DISABLED, nick, &[command], "Command disabled.")
}

/// 219 `<letter> :End of /STATS report`.
pub fn rpl_endofstats(server: &str, nick: &str, letter: &str) -> IrcLine {
    with_text(
        server,
        RPL_ENDOFSTATS,
        nick,
        &[letter],
        "End of /STATS report",
    )
}

/// 262 `:End of TRACE`.
pub fn rpl_traceend(server: &str, nick: &str) -> IrcLine {
    with_text(server, RPL_TRACEEND, nick, &[], "End of TRACE")
}

/// 362 `<name> :Operator enforced Close`.
pub fn rpl_closing(server: &str, nick: &str, name: &str) -> IrcLine {
    with_text(
        server,
        RPL_CLOSING,
        nick,
        &[name],
        "Operator enforced Close",
    )
}

/// 363 `<count> :Connections Closed`.
pub fn rpl_closeend(server: &str, nick: &str, count: usize) -> IrcLine {
    let n = count.to_string();
    with_text(server, RPL_CLOSEEND, nick, &[&n], "Connections Closed")
}
