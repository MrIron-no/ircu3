//! Channel numerics: topic, INVITE, NAMES.

use super::*;

pub const RPL_NOTOPIC: &str = "331";
pub const RPL_TOPIC: &str = "332";
pub const RPL_TOPICWHOTIME: &str = "333";
pub const RPL_INVITING: &str = "341";
pub const RPL_NAMREPLY: &str = "353";
pub const RPL_ENDOFNAMES: &str = "366";

/// 331 `<channel> :No topic is set.`
pub fn rpl_notopic(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(server, RPL_NOTOPIC, nick, &[channel], "No topic is set.")
}

/// 332 `<channel> :<topic>`.
pub fn rpl_topic(server: &str, nick: &str, channel: &str, text: &str) -> IrcLine {
    with_text(server, RPL_TOPIC, nick, &[channel], text)
}

/// The setter as 333 shows it: the nick only (IRCu keeps `topic_nick`), i.e. `set_by` up to its first `!`. Core
/// stores the setter's full `nick!user@host`.
pub fn topic_setter(set_by: &str) -> &str {
    set_by.split('!').next().unwrap_or(set_by)
}

/// 333 `<channel> <setter nick> <set_at seconds>`; `set_by` is cut to [`topic_setter`].
pub fn rpl_topicwhotime(
    server: &str,
    nick: &str,
    channel: &str,
    set_by: &str,
    set_at_secs: u64,
) -> IrcLine {
    tokens_only(
        server,
        RPL_TOPICWHOTIME,
        nick,
        vec![
            channel.to_string(),
            topic_setter(set_by).to_string(),
            set_at_secs.to_string(),
        ],
    )
}

/// 341 `<target> <channel>`.
pub fn rpl_inviting(server: &str, nick: &str, target: &str, channel: &str) -> IrcLine {
    tokens_only(server, RPL_INVITING, nick, owned(&[target, channel]))
}

/// 353 `<symbol> <channel> :<names>`; symbol `=` public, `*` private (+p), `@` secret (+s).
pub fn rpl_namreply(server: &str, nick: &str, symbol: char, channel: &str, names: &str) -> IrcLine {
    IrcLine {
        trailing: Trailing::Always,
        ..numeric(
            server,
            RPL_NAMREPLY,
            nick,
            vec![symbol.to_string(), channel.to_string(), names.to_string()],
        )
    }
}

/// 366 `<channel> :End of /NAMES list.`
pub fn rpl_endofnames(server: &str, nick: &str, channel: &str) -> IrcLine {
    with_text(
        server,
        RPL_ENDOFNAMES,
        nick,
        &[channel],
        "End of /NAMES list.",
    )
}
