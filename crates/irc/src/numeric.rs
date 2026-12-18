//! Numeric replies, worded as IRCu (`ircu2/ircd/s_err.c`).
//!
//! Every helper returns [`IrcLine`]s with the server prefix and the client's nick (`*` before registration) as first
//! parameter, for the caller to send through the checked [`IrcLine::format`] (e.g. `render::to_wire`).
//!
//! - Free text (fixed IRCu texts, and untrusted topics, reasons, realnames, away messages) goes through [`push_text`]:
//!   sanitized, cut to fit 512 bytes, and always written with `:` as IRCu does (`332 me #c :hi`).
//! - Every other parameter is a token. As a middle parameter a malformed one makes the checked format refuse the line;
//!   replies made only of tokens use [`Trailing::Never`], so a malformed last token is refused too instead of being
//!   sent as free text.
//! - Replies listing many items (`303`, `319`, `353` via render) are split over as many lines as fit 512 bytes.

use ircu3_core::state::ListEntry;

use crate::line::{FormatError, IrcLine, MAX_BODY_BYTES, Trailing, sanitize_text, truncate_to_fit};
use crate::render::is_token;

mod bans;
mod channel;
mod errors;
mod info;
mod modes;
mod oper;
mod query;
mod registration;

pub use bans::*;
pub use channel::*;
pub use errors::*;
pub use info::*;
pub use modes::*;
pub use oper::*;
pub use query::*;
pub use registration::*;

/// `:<server> <code> <nick> <params…>`.
pub fn numeric(server: &str, code: &str, nick: &str, params: Vec<String>) -> IrcLine {
    let mut all = Vec::with_capacity(params.len() + 1);
    all.push(nick.to_string());
    all.extend(params);
    IrcLine {
        prefix: Some(server.to_string()),
        command: code.to_string(),
        params: all,
        ..IrcLine::default()
    }
}

/// Append untrusted `text` as the trailing parameter, always written with `:` (as IRCu does): NUL/CR/LF replaced
/// ([`sanitize_text`]) and cut ([`truncate_to_fit`]) so the body, tags excluded, stays within 512 bytes. If the rest of
/// the line is already malformed the text is only sanitized; [`IrcLine::format`] will refuse the line.
pub fn push_text(line: &mut IrcLine, text: &str) {
    let clean = sanitize_text(text);
    line.params.push(String::new());
    line.trailing = Trailing::Always;
    let mut probe = line.clone();
    probe.tags.clear();
    // The last parameter is written as " :", so the text adds exactly its own length.
    let text = match probe.format() {
        Ok(bytes) => truncate_to_fit(&clean, MAX_BODY_BYTES.saturating_sub(bytes.len())),
        Err(_) => clean.as_str(),
    };
    if let Some(last) = line.params.last_mut() {
        *last = text.to_string();
    }
}

/// `<tokens…> :<text>`.
fn with_text(server: &str, code: &str, nick: &str, tokens: &[&str], text: &str) -> IrcLine {
    let mut line = numeric(server, code, nick, owned(tokens));
    push_text(&mut line, text);
    line
}

/// `<tokens…>` with no free text: a malformed last token is refused, not turned into trailing text.
fn tokens_only(server: &str, code: &str, nick: &str, tokens: Vec<String>) -> IrcLine {
    IrcLine {
        trailing: Trailing::Never,
        ..numeric(server, code, nick, tokens)
    }
}

fn owned(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|t| t.to_string()).collect()
}

/// `<tokens…> :<item><sep><item>…` over as many lines as needed to fit 512 bytes each. Each item is followed by a
/// space when `space_after_each` (IRCu's `303`/`319` style: `:a b `), else items are space-separated. An item too long
/// for a line of its own is left out. With no items: one line with empty text if `empty_line`, else none.
fn packed(
    server: &str,
    code: &str,
    nick: &str,
    tokens: &[&str],
    items: &[String],
    space_after_each: bool,
    empty_line: bool,
) -> Vec<IrcLine> {
    let make = |text: &str| {
        let mut line = numeric(server, code, nick, owned(tokens));
        line.params.push(text.to_string());
        line.trailing = Trailing::Always;
        line
    };
    let join = |cur: &str, item: &str| match (space_after_each, cur.is_empty()) {
        (true, _) => format!("{cur}{item} "),
        (false, true) => item.to_string(),
        (false, false) => format!("{cur} {item}"),
    };
    let too_long = |text: &str| make(text).format() == Err(FormatError::TooLong);
    let mut out = Vec::new();
    let mut cur = String::new();
    for item in items.iter().map(|i| sanitize_text(i)) {
        let candidate = join(&cur, &item);
        if !too_long(&candidate) {
            cur = candidate;
            continue;
        }
        let alone = join("", &item);
        if too_long(&alone) {
            continue;
        }
        if !cur.is_empty() {
            out.push(make(&cur));
        }
        cur = alone;
    }
    if !cur.is_empty() || (out.is_empty() && empty_line) {
        out.push(make(&cur));
    }
    out
}

#[cfg(test)]
mod tests;
