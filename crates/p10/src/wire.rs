//! P10 line framing and splitting (ircu2 `ircd/parse.c` `parse_server`, P11.md §1.1).
//!
//! A line is `[@tags ] <prefix> <command> [<param> ...] [:<trailing>]`, at most 512 bytes with its CRLF
//! (`BUFSIZE`). Parameters are split on runs of spaces; at most [`MAX_PARAMS`] are split and the last one keeps the
//! rest of the line. A three-digit command (a relayed numeric reply) has two parameters: the destination and the
//! raw rest of the line, colon included, as `do_numeric` expects.
//!
//! Lines before registration (`PASS`, `SERVER`, `ERROR`) have no prefix: [`parse_unregistered`]. Every other line
//! carries a numeric prefix: [`parse_server`]. Text is decoded lossily as UTF-8, as `crates/irc`'s line codec does.

/// `MAXPARA` (`include/msg.h:36`).
pub const MAX_PARAMS: usize = 15;
/// `BUFSIZE` (`include/ircd_defs.h:98`) less CRLF: the longest line body.
pub const MAX_BODY_BYTES: usize = 510;
/// Longest raw line [`Framer`] keeps (an IRCv3 tag block plus a body); longer lines are cut.
pub const MAX_LINE_BYTES: usize = 8191 + 512;

/// One split line. Equality ignores [`Line::trailing`], which only says how the last parameter is written.
#[derive(Debug, Clone, Default, Eq)]
pub struct Line {
    /// The numeric prefix without its separator; a textual prefix (only before registration) keeps its `:`.
    pub prefix: Option<String>,
    pub command: String,
    pub params: Vec<String>,
    /// Write the last parameter with a `:` even when it would not need one (`Q :reason`), as ircu2's format
    /// strings do. Parsing sets it when the line had one.
    pub trailing: bool,
}

impl PartialEq for Line {
    fn eq(&self, other: &Self) -> bool {
        self.prefix == other.prefix && self.command == other.command && self.params == other.params
    }
}

/// Why a line could not be split or formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Nothing but blanks.
    Empty,
    /// A prefix with no command.
    NoCommand,
    /// A three-digit command outside 001..999.
    BadNumeric,
    /// A prefix with a blank, a NUL, CR or LF, or an empty one.
    BadPrefix,
    /// A middle parameter that is empty, has a blank or starts with `:`, or any parameter with NUL, CR or LF.
    BadParam,
    /// More than [`MAX_PARAMS`] parameters.
    TooManyParams,
    /// Longer than [`MAX_BODY_BYTES`].
    TooLong,
}

/// Splits a line from an established server link: the first word is the prefix.
pub fn parse_server(raw: &[u8]) -> Result<Line, WireError> {
    let body = body_of(raw);
    let mut rest = body.trim_start_matches(' ');
    if rest.is_empty() {
        return Err(WireError::Empty);
    }
    let (prefix, after) = rest.split_once(' ').unwrap_or((rest, ""));
    rest = after;
    split_command(Some(prefix.to_string()), rest)
}

/// Splits a line from a link that has not registered yet: an optional `:prefix`, then the command.
pub fn parse_unregistered(raw: &[u8]) -> Result<Line, WireError> {
    let body = body_of(raw);
    let mut rest = body.trim_start_matches(' ');
    if rest.is_empty() {
        return Err(WireError::Empty);
    }
    let mut prefix = None;
    if rest.starts_with(':') {
        let (p, after) = rest.split_once(' ').unwrap_or((rest, ""));
        prefix = Some(p.to_string());
        rest = after;
    }
    split_command(prefix, rest)
}

/// The body: terminators stripped, the tag block skipped, cut at [`MAX_BODY_BYTES`], decoded lossily; NUL, CR and LF
/// left inside become blanks ([`sanitize_text`]: ircu2 ends a line at CR or LF and a string at NUL), so no parsed
/// field carries them into the mesh.
fn body_of(raw: &[u8]) -> String {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    let mut bytes = &raw[..end];
    let lead = bytes.iter().take_while(|b| **b == b' ').count();
    bytes = &bytes[lead..];
    if bytes.first() == Some(&b'@') {
        bytes = match bytes.iter().position(|b| *b == b' ') {
            Some(sp) => &bytes[sp + 1..],
            None => &[],
        };
    }
    if bytes.len() > MAX_BODY_BYTES {
        bytes = &bytes[..MAX_BODY_BYTES];
    }
    let text = String::from_utf8_lossy(bytes);
    if text.contains(['\0', '\r', '\n']) {
        sanitize_text(&text)
    } else {
        text.into_owned()
    }
}

/// The command and parameters after the prefix (`parse.c:1220-1356`).
fn split_command(prefix: Option<String>, rest: &str) -> Result<Line, WireError> {
    let rest = rest.trim_start_matches(' ');
    if rest.is_empty() {
        return Err(WireError::NoCommand);
    }
    let (command, mut s) = rest.split_once(' ').unwrap_or((rest, ""));
    let numeric = command.len() == 3 && command.bytes().all(|b| b.is_ascii_digit());
    if numeric && command == "000" {
        return Err(WireError::BadNumeric);
    }
    let max = if numeric { 2 } else { MAX_PARAMS };
    let mut params = Vec::new();
    let mut trailing = false;
    loop {
        s = s.trim_start_matches(' ');
        if s.is_empty() {
            break;
        }
        if let Some(t) = s.strip_prefix(':') {
            params.push(if numeric {
                s.to_string()
            } else {
                t.to_string()
            });
            trailing = !numeric;
            break;
        }
        if params.len() + 1 == max {
            params.push(s.to_string());
            break;
        }
        let (word, after) = s.split_once(' ').unwrap_or((s, ""));
        params.push(word.to_string());
        s = after;
    }
    Ok(Line {
        prefix,
        command: command.to_string(),
        params,
        trailing,
    })
}

impl Line {
    /// A line with these parts and no forced trailing colon.
    pub fn new(prefix: Option<String>, command: &str, params: Vec<String>) -> Line {
        Line {
            prefix,
            command: command.to_string(),
            params,
            trailing: false,
        }
    }

    /// The same line with the last parameter written after a `:`.
    pub fn with_trailing(mut self) -> Line {
        self.trailing = true;
        self
    }

    /// The line body without CRLF. Refuses anything that would not split back into the same line.
    pub fn to_wire(&self) -> Result<String, WireError> {
        if self.command.is_empty() || self.command.contains([' ', '\r', '\n', '\0']) {
            return Err(WireError::NoCommand);
        }
        if self.params.len() > MAX_PARAMS {
            return Err(WireError::TooManyParams);
        }
        let mut out = String::new();
        if let Some(p) = &self.prefix {
            if p.is_empty() || p.contains([' ', '\r', '\n', '\0']) {
                return Err(WireError::BadPrefix);
            }
            out.push_str(p);
            out.push(' ');
        }
        out.push_str(&self.command);
        let last = self.params.len().saturating_sub(1);
        for (i, p) in self.params.iter().enumerate() {
            if p.contains(['\r', '\n', '\0']) {
                return Err(WireError::BadParam);
            }
            let needs_colon = p.is_empty() || p.contains(' ') || p.starts_with(':');
            out.push(' ');
            if i == last {
                if needs_colon || self.trailing {
                    out.push(':');
                }
            } else if needs_colon {
                return Err(WireError::BadParam);
            }
            out.push_str(p);
        }
        if out.len() > MAX_BODY_BYTES {
            return Err(WireError::TooLong);
        }
        Ok(out)
    }
}

/// At most `max` bytes of `s`, cut at a character boundary.
pub fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Free text made safe for a parameter: CR, LF and NUL become spaces.
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\0') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Splits a byte stream into lines on LF (a CR before it is dropped). Empty lines are skipped; a line longer than
/// [`MAX_LINE_BYTES`] is cut there and the rest up to its LF discarded. Serializable, so a partial line survives a
/// hot reload (ircd's handover record of a P10 link).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Framer {
    buf: Vec<u8>,
    /// Discarding the rest of an over-long line.
    skipping: bool,
}

impl Framer {
    /// Feeds bytes; returns the complete lines, without terminators.
    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for &b in data {
            if b == b'\n' {
                if !self.skipping {
                    let mut line = std::mem::take(&mut self.buf);
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    if !line.is_empty() {
                        out.push(line);
                    }
                }
                self.skipping = false;
                self.buf.clear();
                continue;
            }
            if self.skipping {
                continue;
            }
            self.buf.push(b);
            if self.buf.len() == MAX_LINE_BYTES {
                out.push(std::mem::take(&mut self.buf));
                self.skipping = true;
            }
        }
        out
    }

    /// Bytes held for an incomplete line.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests;
