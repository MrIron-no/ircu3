//! Generic error numerics shared by many commands.

use super::*;

pub const ERR_NOSUCHNICK: &str = "401";
pub const ERR_NOSUCHCHANNEL: &str = "403";
pub const ERR_CANNOTSENDTOCHAN: &str = "404";
pub const ERR_NORECIPIENT: &str = "411";
pub const ERR_NOTEXTTOSEND: &str = "412";
pub const ERR_NOTOPLEVEL: &str = "413";
pub const ERR_WILDTOPLEVEL: &str = "414";
pub const ERR_INPUTTOOLONG: &str = "417";
pub const ERR_UNKNOWNCOMMAND: &str = "421";
pub const ERR_NONICKNAMEGIVEN: &str = "431";
pub const ERR_ERRONEUSNICKNAME: &str = "432";
pub const ERR_NICKNAMEINUSE: &str = "433";
pub const ERR_NICKCOLLISION: &str = "436";
/// IRCu's `ERR_BANNICKCHANGE`; RFC 2812's `ERR_UNAVAILRESOURCE` shares the number.
pub const ERR_BANNICKCHANGE: &str = "437";
/// RFC 2812's `ERR_UNAVAILRESOURCE` (same number as [`ERR_BANNICKCHANGE`]).
pub const ERR_UNAVAILRESOURCE: &str = "437";
pub const ERR_USERNOTINCHANNEL: &str = "441";
pub const ERR_NOTONCHANNEL: &str = "442";
pub const ERR_USERONCHANNEL: &str = "443";
pub const ERR_NOTREGISTERED: &str = "451";
pub const ERR_NEEDMOREPARAMS: &str = "461";
pub const ERR_ALREADYREGISTRED: &str = "462";
pub const ERR_CHANNELISFULL: &str = "471";
pub const ERR_INVITEONLYCHAN: &str = "473";
pub const ERR_BANNEDFROMCHAN: &str = "474";
pub const ERR_BADCHANNELKEY: &str = "475";
pub const ERR_CHANOPRIVSNEEDED: &str = "482";
pub const ERR_NOSUCHSERVER: &str = "402";

/// 401 `<target> :No such nick`.
pub fn err_nosuchnick(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(server, ERR_NOSUCHNICK, nick, &[target], "No such nick")
}

/// 403 `<channel> :No such channel`.
pub fn err_nosuchchannel(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_NOSUCHCHANNEL,
        nick,
        &[channel],
        "No such channel",
    )
}

/// 404 `<channel> :Cannot send to channel`.
pub fn err_cannotsendtochan(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_CANNOTSENDTOCHAN,
        nick,
        &[channel],
        "Cannot send to channel",
    )
}

/// 411 `:No recipient given (<command>)`.
pub fn err_norecipient(server: &str, nick: &str, command: &str) -> IrcLine {
    let text = format!("No recipient given ({command})");
    with_text(server, ERR_NORECIPIENT, nick, &[], &text)
}

/// 412 `:No text to send`.
pub fn err_notexttosend(server: &str, nick: &str) -> IrcLine {
    with_text(server, ERR_NOTEXTTOSEND, nick, &[], "No text to send")
}

/// 413 `<mask> :No toplevel domain specified` (`relay_masked_message`: a `$` mask without a dot).
pub fn err_notoplevel(server: &str, nick: &str, mask: &str) -> IrcLine {
    with_text(
        server,
        ERR_NOTOPLEVEL,
        nick,
        &[mask],
        "No toplevel domain specified",
    )
}

/// 414 `<mask> :Wildcard in toplevel Domain` (`relay_masked_message`: a wildcard after the mask's last dot).
pub fn err_wildtoplevel(server: &str, nick: &str, mask: &str) -> IrcLine {
    with_text(
        server,
        ERR_WILDTOPLEVEL,
        nick,
        &[mask],
        "Wildcard in toplevel Domain",
    )
}

/// 417 `:Input line was too long`.
pub fn err_inputtoolong(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        ERR_INPUTTOOLONG,
        nick,
        &[],
        "Input line was too long",
    )
}

/// 421 `<command> :Unknown command`.
pub fn err_unknowncommand(server: &str, nick: &str, command: &str) -> IrcLine {
    with_text(
        server,
        ERR_UNKNOWNCOMMAND,
        nick,
        &[command],
        "Unknown command",
    )
}

/// 431 `:No nickname given`.
pub fn err_nonicknamegiven(server: &str, nick: &str) -> IrcLine {
    with_text(server, ERR_NONICKNAMEGIVEN, nick, &[], "No nickname given")
}

/// 432 `<nick> :Erroneous Nickname`.
pub fn err_erroneusnickname(server: &str, nick: &str, attempted: &str) -> IrcLine {
    with_text(
        server,
        ERR_ERRONEUSNICKNAME,
        nick,
        &[attempted],
        "Erroneous Nickname",
    )
}

/// 433 `<nick> :Nickname is already in use.`
/// 436 `<nick> :Nickname collision KILL` (ircu2 `s_err.c` 907): the client lost a nick collision.
pub fn err_nickcollision(server: &str, nick: &str, collided: &str) -> IrcLine {
    with_text(
        server,
        ERR_NICKCOLLISION,
        nick,
        &[collided],
        "Nickname collision KILL",
    )
}

pub fn err_nicknameinuse(server: &str, nick: &str, attempted: &str) -> IrcLine {
    with_text(
        server,
        ERR_NICKNAMEINUSE,
        nick,
        &[attempted],
        "Nickname is already in use.",
    )
}

/// 437 `<channel> :Cannot change nickname while banned on channel or channel is moderated`.
pub fn err_bannickchange(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_BANNICKCHANGE,
        nick,
        &[channel],
        "Cannot change nickname while banned on channel or channel is moderated",
    )
}

/// 437 `<target> :<reason>` (RFC 2812 `ERR_UNAVAILRESOURCE`): a request the mesh refused or cannot serve yet. Not in
/// IRCu's `s_err.c`; the reason is the caller's.
pub fn err_unavailresource(server: &str, nick: &str, target: &str, reason: &str) -> IrcLine {
    with_text(server, ERR_UNAVAILRESOURCE, nick, &[target], reason)
}

/// 441 `<target> <channel> :They aren't on that channel`.
pub fn err_usernotinchannel(server: &str, nick: &str, target: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_USERNOTINCHANNEL,
        nick,
        &[target, channel],
        "They aren't on that channel",
    )
}

/// 442 `<channel> :You're not on that channel`.
pub fn err_notonchannel(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_NOTONCHANNEL,
        nick,
        &[channel],
        "You're not on that channel",
    )
}

/// 443 `<target> <channel> :is already on channel`.
pub fn err_useronchannel(server: &str, nick: &str, target: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_USERONCHANNEL,
        nick,
        &[target, channel],
        "is already on channel",
    )
}

/// 451 `:You have not registered`.
pub fn err_notregistered(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        ERR_NOTREGISTERED,
        nick,
        &[],
        "You have not registered",
    )
}

/// 461 `<command> :Not enough parameters`. A command of several words (IRCu's `MODE +k`) is sent as one parameter per
/// word; as a single parameter its space would make the checked format refuse the line.
pub fn err_needmoreparams(server: &str, nick: &str, command: &str) -> IrcLine {
    let words: Vec<&str> = command.split(' ').filter(|w| !w.is_empty()).collect();
    with_text(
        server,
        ERR_NEEDMOREPARAMS,
        nick,
        &words,
        "Not enough parameters",
    )
}

/// 462 `:You may not reregister`.
pub fn err_alreadyregistred(server: &str, nick: &str) -> IrcLine {
    with_text(
        server,
        ERR_ALREADYREGISTRED,
        nick,
        &[],
        "You may not reregister",
    )
}

/// 471 `<channel> :Cannot join channel (+l)`.
pub fn err_channelisfull(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_CHANNELISFULL,
        nick,
        &[channel],
        "Cannot join channel (+l)",
    )
}

/// 473 `<channel> :Cannot join channel (+i)`.
pub fn err_inviteonlychan(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_INVITEONLYCHAN,
        nick,
        &[channel],
        "Cannot join channel (+i)",
    )
}

/// 474 `<channel> :Cannot join channel (+b)`.
pub fn err_bannedfromchan(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_BANNEDFROMCHAN,
        nick,
        &[channel],
        "Cannot join channel (+b)",
    )
}

/// 475 `<channel> :Cannot join channel (+k)`.
pub fn err_badchannelkey(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_BADCHANNELKEY,
        nick,
        &[channel],
        "Cannot join channel (+k)",
    )
}

/// 482 `<channel> :You're not channel operator`.
pub fn err_chanoprivsneeded(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        ERR_CHANOPRIVSNEEDED,
        nick,
        &[channel],
        "You're not channel operator",
    )
}

/// 402 `<server> :No such server`.
pub fn err_nosuchserver(server: &str, nick: &str, target: &str) -> IrcLine {
    with_text(server, ERR_NOSUCHSERVER, nick, &[target], "No such server")
}
