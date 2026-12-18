//! IRC line codec: RFC 1459 framing with IRCv3 message tags.
//!
//! Wire form: `['@' tags ' '] [':' prefix ' '] command {' ' middle} [' ' ':' trailing] CRLF`.
//!
//! Limits (checked on raw bytes, before UTF-8 decoding):
//! - the body (everything after the tag section) is at most [`MAX_BODY_BYTES`] = 512 bytes *including* the CRLF, even
//!   when the line arrived with a bare LF or no terminator;
//! - the whole tag section, including the leading `@` and the trailing space, is at most [`MAX_TAG_SECTION_BYTES`];
//! - client-only tags (`+` prefix), as `key[=value]` items joined by `;`, are at most [`MAX_CLIENT_TAG_BYTES`].
//!
//! Lines a client sends ([`LineDecoder`], [`parse_client`]) have IRCu's tighter tag limit: all tag data, not only
//! client-only tags, is at most [`MAX_CLIENT_TAG_BYTES`] (IRCu's `TAGDATA_CLIENT_MAX` in `parse_client`).
//!
//! Over-long lines are **rejected**, never truncated, as IRCu does for clients (`parse_client` answers
//! `ERR_INPUTTOOLONG` and drops the line when the body after the tags is over 510 bytes or the tag data over 4094;
//! only server links' `server_dopacket` cuts lines): [`parse`] returns [`LineError::TooLong`] (or one of the tag errors)
//! and the server answers `417 ERR_INPUTTOOLONG` and drops the line.
//!
//! [`IrcLine::format`] is checked: it refuses ([`FormatError`]) any line that would not parse back as the same
//! message, which covers CR/LF/NUL injection through untrusted fields and every limit above. Renderers that emit
//! untrusted free text (topics, kick/part/quit reasons, realnames) must pass it through [`sanitize_text`] and cut it
//! with [`truncate_to_fit`] so the line fits, rather than relying on `format` failing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Body limit, CRLF included (RFC 1459).
pub const MAX_BODY_BYTES: usize = 512;
/// Whole tag section including `@` and the trailing space (IRCv3 message-tags).
pub const MAX_TAG_SECTION_BYTES: usize = 8191;
/// Client-only (`+`) tag data, excluding `@` and the trailing space (IRCv3 message-tags).
pub const MAX_CLIENT_TAG_BYTES: usize = 4094;
/// Longest raw line [`LineDecoder`] buffers, terminator included.
pub const MAX_LINE_BYTES: usize = MAX_TAG_SECTION_BYTES + MAX_BODY_BYTES;
/// [`LineDecoder`] releases buffer capacity above this after each line.
const SHRINK_ABOVE_BYTES: usize = 1024;

/// One IRC message. `tags` with value `None` are bare (`@key`); an empty value parses as `None` (IRCv3: `key=` equals
/// `key`). `command` is uppercase letters or a 3-digit numeric. The last of `params` may contain spaces or be empty.
///
/// Equality ignores [`IrcLine::trailing`]: two lines are equal when they carry the same message, whatever syntax
/// formatting would give the last parameter.
#[derive(Debug, Clone, Default, Eq)]
pub struct IrcLine {
    pub tags: BTreeMap<String, Option<String>>,
    pub prefix: Option<String>,
    pub command: String,
    pub params: Vec<String>,
    /// How [`IrcLine::format`] writes the last parameter. Formatting only: [`parse`] always yields
    /// [`Trailing::Auto`], whatever syntax the line used.
    pub trailing: Trailing,
}

impl PartialEq for IrcLine {
    fn eq(&self, other: &Self) -> bool {
        self.tags == other.tags
            && self.prefix == other.prefix
            && self.command == other.command
            && self.params == other.params
    }
}

/// Syntax of the last parameter when formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Trailing {
    /// `:` only when needed (empty, contains a space or starts with `:`).
    #[default]
    Auto,
    /// Always `:`, as IRCu writes replies whose format has a `:` (e.g. `CAP * ACK :sasl`).
    Always,
    /// Never `:`: the last parameter must be a token, else [`IrcLine::format`] refuses the line
    /// ([`FormatError::BadParam`]). For replies whose parameters are all tokens, so a malformed one is refused instead
    /// of turning into free text.
    Never,
    /// Always `:`, and an empty middle parameter is written as nothing (two spaces in a row), as IRCu's `%s` of an
    /// empty string. Only for the replies IRCu sends that way (`512` from `m_gline` without a mask); such a line does
    /// not read back equal, since [`parse`] collapses the spaces.
    AlwaysEmptyMiddle,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineError {
    /// Empty or whitespace-only line. Servers ignore it silently.
    #[error("empty line")]
    Empty,
    /// Body over 512 bytes including CRLF.
    #[error("input line too long")]
    TooLong,
    /// Tag section over 8191 bytes.
    #[error("tag section too long")]
    TagsTooLong,
    /// Client-only tag data over 4094 bytes, or (from [`parse_client`]) any tag data of a client line over 4094 bytes.
    #[error("client tag data too long")]
    ClientTagsTooLong,
    /// Empty tag section, empty tag item or empty key.
    #[error("malformed tag")]
    BadTag,
    /// `:` not followed by a prefix.
    #[error("malformed prefix")]
    BadPrefix,
    #[error("missing command")]
    MissingCommand,
    /// Not letters only and not a 3-digit numeric.
    #[error("malformed command {0:?}")]
    BadCommand(String),
    /// NUL, or CR/LF inside the line.
    #[error("forbidden character in line")]
    BadChar,
    /// [`LineDecoder`] saw more than [`MAX_LINE_BYTES`] without a newline; bytes up to the next LF are dropped.
    #[error("line exceeds buffer limit")]
    Overflow,
}

/// Why [`IrcLine::format`] refused a line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// CR, LF or NUL in the prefix, command, a tag key or a parameter, or NUL in a tag value (values escape CR/LF).
    #[error("forbidden character (CR, LF or NUL) in line")]
    BadChar,
    /// Empty prefix or a prefix containing a space.
    #[error("malformed prefix")]
    BadPrefix,
    #[error("missing command")]
    MissingCommand,
    /// Not uppercase ASCII letters only and not a 3-digit numeric.
    #[error("malformed command {0:?}")]
    BadCommand(String),
    /// Key not of the form `[+][vendor/]name` (vendor `[A-Za-z0-9.-]+`, name `[A-Za-z0-9-]+`).
    #[error("malformed tag key {0:?}")]
    BadTagKey(String),
    /// Parameter at this index is a middle (not last, or last with [`Trailing::Never`]) but is empty, contains a space or
    /// starts with `:`.
    #[error("malformed middle parameter {0}")]
    BadParam(usize),
    /// Body over 512 bytes including CRLF.
    #[error("line body too long")]
    TooLong,
    /// Tag section over 8191 bytes.
    #[error("tag section too long")]
    TagsTooLong,
    /// Client-only tag data over 4094 bytes.
    #[error("client tag data too long")]
    ClientTagsTooLong,
}

/// Replace NUL, CR and LF with a space so untrusted free text can be a trailing parameter.
pub fn sanitize_text(s: &str) -> String {
    s.replace(['\0', '\r', '\n'], " ")
}

/// Longest prefix of `s` that is at most `max_bytes` long and ends on a char boundary.
pub fn truncate_to_fit(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// IRCv3 tag key: `[+]?([A-Za-z0-9.-]+/)?[A-Za-z0-9-]+`.
fn valid_tag_key(key: &[u8]) -> bool {
    let key = key.strip_prefix(b"+").unwrap_or(key);
    let (vendor, name) = match key.iter().position(|&b| b == b'/') {
        Some(i) => (Some(&key[..i]), &key[i + 1..]),
        None => (None, key),
    };
    let name_ok = !name.is_empty() && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-');
    let vendor_ok = vendor.is_none_or(|v| {
        !v.is_empty()
            && v.iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    });
    name_ok && vendor_ok
}

/// Not writable as a middle parameter.
fn needs_trailing(p: &str) -> bool {
    p.is_empty() || p.contains(' ') || p.starts_with(':')
}

fn has_forbidden(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

/// Parse one line. A trailing `\r\n`, `\n` or `\r` is stripped; invalid UTF-8 is replaced lossily. Letter commands are
/// uppercased. Runs of spaces between parameters are collapsed; spaces at the end of a line without trailing are ignored.
pub fn parse(raw: &[u8]) -> Result<IrcLine, LineError> {
    let raw = strip_terminator(raw);
    if raw.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(LineError::BadChar);
    }
    if raw.iter().all(|&b| b == b' ') {
        return Err(LineError::Empty);
    }

    let mut rest = raw;
    let mut tags = BTreeMap::new();
    if let Some(after_at) = rest.strip_prefix(b"@") {
        let end = after_at
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(after_at.len());
        // '@' + tag data + the terminating space.
        if end + 2 > MAX_TAG_SECTION_BYTES {
            return Err(LineError::TagsTooLong);
        }
        tags = parse_tags(&after_at[..end])?;
        rest = after_at.get(end + 1..).unwrap_or(&[]);
    }

    if rest.len() + 2 > MAX_BODY_BYTES {
        return Err(LineError::TooLong);
    }
    rest = skip_spaces(rest);

    let mut prefix = None;
    if let Some(after_colon) = rest.strip_prefix(b":") {
        let (p, r) = split_word(after_colon);
        if p.is_empty() {
            return Err(LineError::BadPrefix);
        }
        prefix = Some(lossy(p));
        rest = skip_spaces(r);
    }

    let (cmd, mut rest) = split_word(rest);
    if cmd.is_empty() {
        return Err(LineError::MissingCommand);
    }
    let command = lossy(cmd);
    let numeric = cmd.len() == 3 && cmd.iter().all(u8::is_ascii_digit);
    if !numeric && !cmd.iter().all(u8::is_ascii_alphabetic) {
        return Err(LineError::BadCommand(command));
    }
    let command = command.to_ascii_uppercase();

    let mut params = Vec::new();
    loop {
        rest = skip_spaces(rest);
        if rest.is_empty() {
            break;
        }
        if let Some(trailing) = rest.strip_prefix(b":") {
            params.push(lossy(trailing));
            break;
        }
        let (word, r) = split_word(rest);
        params.push(lossy(word));
        rest = r;
    }

    Ok(IrcLine {
        tags,
        prefix,
        command,
        params,
        trailing: Trailing::Auto,
    })
}

/// [`parse`] a line a client sent. As IRCu's `parse_client`, all of its tag data (every tag, `@` and the separating
/// space excluded) is at most [`MAX_CLIENT_TAG_BYTES`], else [`LineError::ClientTagsTooLong`].
pub fn parse_client(raw: &[u8]) -> Result<IrcLine, LineError> {
    if let Some(tags) = strip_terminator(raw).strip_prefix(b"@") {
        let end = tags.iter().position(|&b| b == b' ').unwrap_or(tags.len());
        if end > MAX_CLIENT_TAG_BYTES {
            return Err(LineError::ClientTagsTooLong);
        }
    }
    parse(raw)
}

impl IrcLine {
    /// Wire bytes ending in CRLF. Tags in key order, values escaped. The last parameter uses trailing syntax as
    /// [`IrcLine::trailing`] says: by default only when it is empty, contains a space or starts with `:`.
    ///
    /// Refuses any line that [`parse`] would not read back as `self` (up to `Some("")` tag values, which read back as
    /// `None`, and `trailing`, which reads back as [`Trailing::Auto`]) or that breaks a limit, so the output is always
    /// exactly one line.
    pub fn format(&self) -> Result<Vec<u8>, FormatError> {
        self.validate()?;
        let out = self.format_unchecked();
        // Tag keys and escaped values contain no space, so the tag section ends at the first one.
        let tag_len = if self.tags.is_empty() {
            0
        } else {
            out.iter()
                .position(|&b| b == b' ')
                .map_or(out.len(), |i| i + 1)
        };
        if tag_len > MAX_TAG_SECTION_BYTES {
            return Err(FormatError::TagsTooLong);
        }
        if tag_len > 0 {
            let client: Vec<usize> = out[1..tag_len - 1]
                .split(|&b| b == b';')
                .filter(|item| item.starts_with(b"+"))
                .map(<[u8]>::len)
                .collect();
            if !client.is_empty()
                && client.iter().sum::<usize>() + client.len() - 1 > MAX_CLIENT_TAG_BYTES
            {
                return Err(FormatError::ClientTagsTooLong);
            }
        }
        if out.len() - tag_len > MAX_BODY_BYTES {
            return Err(FormatError::TooLong);
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), FormatError> {
        if self.prefix.as_deref().is_some_and(has_forbidden)
            || has_forbidden(&self.command)
            || self.params.iter().any(|p| has_forbidden(p))
            || self
                .tags
                .iter()
                .any(|(k, v)| has_forbidden(k) || v.as_deref().is_some_and(|v| v.contains('\0')))
        {
            return Err(FormatError::BadChar);
        }
        if let Some(key) = self.tags.keys().find(|k| !valid_tag_key(k.as_bytes())) {
            return Err(FormatError::BadTagKey(key.clone()));
        }
        if self
            .prefix
            .as_deref()
            .is_some_and(|p| p.is_empty() || p.contains(' '))
        {
            return Err(FormatError::BadPrefix);
        }
        let cmd = self.command.as_bytes();
        if cmd.is_empty() {
            return Err(FormatError::MissingCommand);
        }
        // Uppercase only: `parse` uppercases letter commands, so lowercase would not read back equal.
        let numeric = cmd.len() == 3 && cmd.iter().all(u8::is_ascii_digit);
        if !numeric && !cmd.iter().all(u8::is_ascii_uppercase) {
            return Err(FormatError::BadCommand(self.command.clone()));
        }
        let middles = match self.trailing {
            Trailing::Never => self.params.as_slice(),
            Trailing::Auto | Trailing::Always | Trailing::AlwaysEmptyMiddle => {
                self.params.split_last().map_or(&[][..], |(_, m)| m)
            }
        };
        let bad = |m: &String| match self.trailing {
            Trailing::AlwaysEmptyMiddle => !m.is_empty() && needs_trailing(m),
            _ => needs_trailing(m),
        };
        if let Some(i) = middles.iter().position(bad) {
            return Err(FormatError::BadParam(i));
        }
        Ok(())
    }

    /// Serialize without any check. Only called after [`IrcLine::validate`].
    fn format_unchecked(&self) -> Vec<u8> {
        let mut out = String::new();
        if !self.tags.is_empty() {
            out.push('@');
            for (i, (key, value)) in self.tags.iter().enumerate() {
                if i > 0 {
                    out.push(';');
                }
                out.push_str(key);
                if let Some(v) = value.as_deref().filter(|v| !v.is_empty()) {
                    out.push('=');
                    escape_tag_value(v, &mut out);
                }
            }
            out.push(' ');
        }
        if let Some(p) = &self.prefix {
            out.push(':');
            out.push_str(p);
            out.push(' ');
        }
        out.push_str(&self.command);
        if let Some((last, middles)) = self.params.split_last() {
            for m in middles {
                out.push(' ');
                out.push_str(m);
            }
            out.push(' ');
            if matches!(
                self.trailing,
                Trailing::Always | Trailing::AlwaysEmptyMiddle
            ) || needs_trailing(last)
            {
                out.push(':');
            }
            out.push_str(last);
        }
        out.push_str("\r\n");
        out.into_bytes()
    }
}

/// Streaming splitter of client input: feed raw socket bytes, get lines parsed by [`parse_client`]. Splits on LF (a CR
/// before it is stripped by [`parse`]).
/// Empty lines are skipped. A line longer than [`MAX_LINE_BYTES`] yields one [`LineError::Overflow`]; the decoder then
/// drops bytes up to the next LF and resumes, so its buffer never exceeds [`MAX_LINE_BYTES`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineDecoder {
    #[serde(with = "serde_bytes")]
    buf: Vec<u8>,
    discarding: bool,
}

impl LineDecoder {
    pub fn new() -> LineDecoder {
        LineDecoder::default()
    }

    /// Bytes held for an incomplete line.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Empty the buffer, giving back memory a long (tagged) line made it grow, so idle connections stay small.
    fn reset_buf(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > SHRINK_ABOVE_BYTES {
            self.buf.shrink_to(SHRINK_ABOVE_BYTES);
        }
    }

    pub fn feed(&mut self, mut data: &[u8]) -> Vec<Result<IrcLine, LineError>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let newline = data.iter().position(|&b| b == b'\n');
            let chunk = &data[..newline.unwrap_or(data.len())];
            data = newline.map_or(&[][..], |i| &data[i + 1..]);

            if self.discarding {
                if newline.is_some() {
                    self.discarding = false;
                }
                continue;
            }
            if self.buf.len() + chunk.len() >= MAX_LINE_BYTES {
                self.reset_buf();
                out.push(Err(LineError::Overflow));
                self.discarding = newline.is_none();
                continue;
            }
            self.buf.extend_from_slice(chunk);
            if newline.is_some() {
                match parse_client(&self.buf) {
                    Err(LineError::Empty) => {}
                    r => out.push(r),
                }
                self.reset_buf();
            }
        }
        out
    }
}

fn strip_terminator(raw: &[u8]) -> &[u8] {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    raw.strip_suffix(b"\r").unwrap_or(raw)
}

fn skip_spaces(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| b == b' ').count();
    &s[n..]
}

/// Up to the next space (exclusive) and the remainder starting at that space.
fn split_word(s: &[u8]) -> (&[u8], &[u8]) {
    let end = s.iter().position(|&b| b == b' ').unwrap_or(s.len());
    s.split_at(end)
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn parse_tags(data: &[u8]) -> Result<BTreeMap<String, Option<String>>, LineError> {
    if data.is_empty() {
        return Err(LineError::BadTag);
    }
    let mut tags = BTreeMap::new();
    let mut client_bytes = 0usize;
    let mut client_items = 0usize;
    for item in data.split(|&b| b == b';') {
        let (key, value) = match item.iter().position(|&b| b == b'=') {
            Some(i) => (&item[..i], Some(&item[i + 1..])),
            None => (item, None),
        };
        if !valid_tag_key(key) {
            return Err(LineError::BadTag);
        }
        if key.starts_with(b"+") {
            client_bytes += item.len();
            client_items += 1;
        }
        let value = value
            .filter(|v| !v.is_empty())
            .map(|v| lossy(&unescape_tag_value(v)));
        tags.insert(lossy(key), value);
    }
    // Item bytes plus the ';' separators between client items.
    if client_items > 0 && client_bytes + client_items - 1 > MAX_CLIENT_TAG_BYTES {
        return Err(LineError::ClientTagsTooLong);
    }
    Ok(tags)
}

fn unescape_tag_value(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut iter = v.iter();
    while let Some(&b) = iter.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        // A trailing lone backslash is dropped; an unknown escape yields the escaped byte.
        match iter.next() {
            Some(b':') => out.push(b';'),
            Some(b's') => out.push(b' '),
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(&other) => out.push(other),
            None => {}
        }
    }
    out
}

fn escape_tag_value(v: &str, out: &mut String) {
    for c in v.chars() {
        match c {
            ';' => out.push_str("\\:"),
            ' ' => out.push_str("\\s"),
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests;
