//! WebSocket for IRC clients (RFC 6455 with the IRCv3 WebSocket subprotocols), as ircu2's `ircd/websocket.c` speaks
//! it. Sans-IO: the HTTP upgrade request ([`parse_request`]), the frame decoder ([`Decoder`]) and encoder
//! ([`Encoder`]); the runtime drives them (`runtime/client.rs` before the client opens, the actor after).
//!
//! - **Handshake**: a `GET` with `Upgrade: websocket`, `Connection: upgrade` (tokens, any case, comma lists allowed)
//!   and a `Sec-WebSocket-Key`; a stated `Sec-WebSocket-Version` must be `13` (an absent one is tolerated, as ircu2
//!   does). With `websocket_allowed_origins` set the `Origin` must be one of them (ircu2
//!   `FEAT_WEBSOCKET_ALLOWED_ORIGINS`; unset: not checked). Subprotocol: the client's first of `binary.ircv3.net` and
//!   `text.ircv3.net`; none offered (or neither): text frames and no `Sec-WebSocket-Protocol` in the answer. On a
//!   `proxy = "cloudflare"` listener `CF-Connecting-IP` is the client's address and must be a valid one; anywhere
//!   else the header is ignored. The request may take [`HANDSHAKE_MAX`] bytes; a refused one is answered `400`.
//! - **Client to server**: every frame must be masked (an unmasked one fails the connection). Text, binary and
//!   continuation frames make up one IRC line per message (`\r\n` appended at the final fragment, a trailing CR/LF of
//!   the message dropped); a message longer than an IRC line ([`MAX_MESSAGE`]: tags and body) is cut there and its
//!   rest dropped, so the IRC layer sees an overlong line, as from a TCP client. Ping is answered with a Pong of the
//!   same data, Pong is ignored, Close is answered with a Close (1000) and ends the connection; control frames over
//!   125 bytes and reserved opcodes are skipped, as ircu2 does. Incoming text is not checked for UTF-8 (ircu2 does not
//!   either).
//! - **Server to client**: one unmasked frame per IRC line without its CRLF; text frames (`text.ircv3.net` or no
//!   subprotocol) carry the line with every invalid UTF-8 byte replaced by U+FFFD (ircu2 `sanitize_utf8`), binary
//!   frames carry it as is.

use serde::{Deserialize, Serialize};

/// Longest HTTP upgrade request (ircu2 `WEBSOCKET_HANDSHAKE_MAX`).
pub const HANDSHAKE_MAX: usize = 4096;
/// Longest client message delivered: an IRC line's tags and body; the rest of a longer message is dropped.
pub const MAX_MESSAGE: usize = ircu3_irc::line::MAX_LINE_BYTES;
/// The RFC 6455 accept GUID.
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The answer to a refused upgrade (ircu2 `websocket_send_http_error`).
pub const HTTP_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nSec-WebSocket-Version: 13\r\n\
Content-Length: 0\r\n\r\n";
pub const SUBPROTOCOL_TEXT: &str = "text.ircv3.net";
pub const SUBPROTOCOL_BINARY: &str = "binary.ircv3.net";

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;
/// Close status: normal closure.
pub const CLOSE_NORMAL: u16 = 1000;
/// Close status: going away (the server shuts down).
pub const CLOSE_GOING_AWAY: u16 = 1001;
/// Close status: protocol error.
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;

/// How IRC lines travel to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    /// Text frames, UTF-8 sanitized (`text.ircv3.net`, or no subprotocol).
    Text,
    /// Binary frames, the line as is (`binary.ircv3.net`).
    Binary,
}

/// An accepted upgrade request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upgrade {
    /// The `101` answer to write.
    pub response: Vec<u8>,
    pub mode: Mode,
    /// The negotiated subprotocol, if any.
    pub subprotocol: Option<&'static str>,
    /// `CF-Connecting-IP` (only when trusted): the client's address.
    pub client_ip: Option<std::net::IpAddr>,
    /// The request's length: bytes after it are the client's first frames.
    pub len: usize,
}

/// What the bytes of an upgrade request so far say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    NeedMore,
    /// Refused (the reason, for logs): answer [`HTTP_400`] and close.
    Invalid(&'static str),
    Done(Upgrade),
}

/// The settings an upgrade request is checked against.
#[derive(Debug, Clone, Copy, Default)]
pub struct HandshakeRules<'a> {
    /// Trust `CF-Connecting-IP` (a `proxy = "cloudflare"` listener): it is then required.
    pub trust_cloudflare: bool,
    /// `websocket_allowed_origins`: when not empty, the `Origin` must match one (ASCII case-insensitive).
    pub allowed_origins: &'a [String],
}

/// Whether `token` occurs anywhere in `value`, ignoring ASCII case (ircu2 `header_has_token`).
fn has_token(value: &str, token: &str) -> bool {
    value.to_ascii_lowercase().contains(token)
}

/// Parses the upgrade request at the start of `buf` (everything received so far).
pub fn parse_request(buf: &[u8], rules: HandshakeRules<'_>) -> Request {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() >= HANDSHAKE_MAX {
            Request::Invalid("upgrade request too long")
        } else {
            Request::NeedMore
        };
    };
    let len = end + 4;
    if len > HANDSHAKE_MAX {
        return Request::Invalid("upgrade request too long");
    }
    let text = String::from_utf8_lossy(&buf[..end]);
    let (mut upgrade, mut connection) = (false, false);
    let (mut key, mut version, mut origin, mut protocols, mut cf_ip) = ("", "", "", "", None);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    if !request_line.starts_with("GET ") {
        return Request::Invalid("not a GET request");
    }
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "upgrade" => upgrade = has_token(value, "websocket"),
            "connection" => connection = has_token(value, "upgrade"),
            "sec-websocket-key" => key = value,
            "sec-websocket-version" => version = value,
            "origin" => origin = value,
            "sec-websocket-protocol" => protocols = value,
            "cf-connecting-ip" if rules.trust_cloudflare => cf_ip = Some(value),
            _ => {}
        }
    }
    if !upgrade || !connection || key.is_empty() {
        return Request::Invalid("not a WebSocket upgrade");
    }
    if !version.is_empty() && version != "13" {
        return Request::Invalid("unsupported WebSocket version");
    }
    if !rules.allowed_origins.is_empty()
        && !rules
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
    {
        return Request::Invalid("origin not allowed");
    }
    let client_ip = if rules.trust_cloudflare {
        match cf_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) {
            Some(ip) if !ip.to_canonical().is_unspecified() => Some(ip.to_canonical()),
            _ => return Request::Invalid("no valid CF-Connecting-IP"),
        }
    } else {
        None
    };
    let mut mode = Mode::Text;
    let mut subprotocol = None;
    for p in protocols.split(',').map(|p| p.trim_matches([' ', '\t'])) {
        if p == SUBPROTOCOL_BINARY {
            (mode, subprotocol) = (Mode::Binary, Some(SUBPROTOCOL_BINARY));
            break;
        }
        if p == SUBPROTOCOL_TEXT {
            (mode, subprotocol) = (Mode::Text, Some(SUBPROTOCOL_TEXT));
            break;
        }
    }
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        accept_key(key)
    );
    if let Some(p) = subprotocol {
        response.push_str(&format!("Sec-WebSocket-Protocol: {p}\r\n"));
    }
    response.push_str("\r\n");
    Request::Done(Upgrade {
        response: response.into_bytes(),
        mode,
        subprotocol,
        client_ip,
        len,
    })
}

/// `Sec-WebSocket-Accept` for `key`: base64 of the SHA-1 of the key and the GUID.
pub fn accept_key(key: &str) -> String {
    use base64::Engine as _;
    let digest = sha1(format!("{key}{GUID}").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// SHA-1 (FIPS 180-4), only for the accept key: the handshake's checksum, not a security boundary.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        chunk.copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// One frame being received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Frame {
    fin: bool,
    opcode: u8,
    mask: [u8; 4],
    len: u64,
    /// Payload bytes received so far.
    done: u64,
}

/// Both halves of a WebSocket client connection, as the actor keeps them (and a handover carries them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Codec {
    pub decoder: Decoder,
    pub encoder: Encoder,
}

impl Codec {
    pub fn new(mode: Mode) -> Codec {
        Codec {
            decoder: Decoder::default(),
            encoder: Encoder::new(mode),
        }
    }
}

/// The client-to-server half of a connection: frames in, IRC lines out. Its state survives a hot reload
/// (`ClientRecord::ws`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decoder {
    /// A frame header not complete yet (at most 14 bytes).
    #[serde(with = "serde_bytes")]
    head: Vec<u8>,
    frame: Option<Frame>,
    /// The data message being assembled (at most [`MAX_MESSAGE`] bytes).
    #[serde(with = "serde_bytes")]
    message: Vec<u8>,
    /// The control frame's payload being received (at most 125 bytes).
    #[serde(with = "serde_bytes")]
    control: Vec<u8>,
    /// The connection ended (Close or a protocol violation): nothing more is decoded.
    ended: bool,
}

/// What a [`Decoder::decode`] call produced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// IRC lines for the server, each ending in CRLF.
    pub lines: Vec<u8>,
    /// Frames to write back to the client (Pong, Close), in order.
    pub reply: Vec<u8>,
    /// The connection ends here.
    pub end: Option<End>,
}

/// Why a WebSocket connection ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The client sent Close (answered).
    Closed,
    /// The client broke the protocol (the reason); a Close (1002) is in the reply.
    Violation(&'static str),
}

/// The header length of a frame whose first two bytes are `b0`, `b1`.
fn header_len(b1: u8) -> usize {
    let ext = match b1 & 0x7F {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext + if b1 & 0x80 != 0 { 4 } else { 0 }
}

impl Decoder {
    /// Decodes `input`, the next bytes from the client.
    pub fn decode(&mut self, mut input: &[u8]) -> Decoded {
        let mut out = Decoded::default();
        while !input.is_empty() && !self.ended {
            let Some(frame) = self.frame.as_mut() else {
                // Header bytes.
                let need = if self.head.len() < 2 {
                    2
                } else {
                    header_len(self.head[1])
                };
                let take = (need - self.head.len()).min(input.len());
                self.head.extend_from_slice(&input[..take]);
                input = &input[take..];
                if self.head.len() >= 2 && self.head[1] & 0x80 == 0 {
                    self.fail(&mut out, "unmasked frame from a client");
                    break;
                }
                if self.head.len() >= 2 && self.head.len() == header_len(self.head[1]) {
                    self.start_frame(&mut out);
                }
                continue;
            };
            let left = frame.len - frame.done;
            let take = usize::try_from(left).unwrap_or(usize::MAX).min(input.len());
            let (chunk, rest) = input.split_at(take);
            input = rest;
            let control = frame.opcode & 0x08 != 0;
            let data = matches!(frame.opcode, OP_CONT | OP_TEXT | OP_BINARY);
            let keep = if control { frame.len <= 125 } else { data };
            if keep {
                let sink = if control {
                    &mut self.control
                } else {
                    &mut self.message
                };
                for (i, &b) in chunk.iter().enumerate() {
                    if !control && sink.len() >= MAX_MESSAGE {
                        break;
                    }
                    let k = frame.mask[usize::try_from((frame.done + i as u64) % 4).unwrap_or(0)];
                    sink.push(b ^ k);
                }
            }
            frame.done += take as u64;
            if frame.done == frame.len {
                self.end_frame(&mut out);
            }
        }
        out
    }

    /// The header in `head` is complete: start its frame.
    fn start_frame(&mut self, out: &mut Decoded) {
        let h = std::mem::take(&mut self.head);
        let (fin, opcode) = (h[0] & 0x80 != 0, h[0] & 0x0F);
        let (len, at) = match h[1] & 0x7F {
            126 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
            127 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&h[2..10]);
                (u64::from_be_bytes(b), 10)
            }
            n => (u64::from(n), 2),
        };
        let mask = [h[at], h[at + 1], h[at + 2], h[at + 3]];
        self.frame = Some(Frame {
            fin,
            opcode,
            mask,
            len,
            done: 0,
        });
        if len == 0 {
            self.end_frame(out);
        }
    }

    /// The frame in progress is complete.
    fn end_frame(&mut self, out: &mut Decoded) {
        let Some(frame) = self.frame.take() else {
            return;
        };
        let payload = std::mem::take(&mut self.control);
        match frame.opcode {
            OP_CLOSE if frame.len <= 125 => {
                out.reply.extend_from_slice(&close_frame(CLOSE_NORMAL));
                out.end = Some(End::Closed);
                self.ended = true;
            }
            OP_PING if frame.len <= 125 => {
                out.reply.extend_from_slice(&frame_bytes(OP_PONG, &payload));
            }
            OP_CONT | OP_TEXT | OP_BINARY if frame.fin => {
                let mut msg = std::mem::take(&mut self.message);
                while msg.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
                    msg.pop();
                }
                if !msg.is_empty() {
                    out.lines.extend_from_slice(&msg);
                    out.lines.extend_from_slice(b"\r\n");
                }
            }
            // A fragment (more follows), a Pong, an oversized control frame or a reserved opcode.
            _ => {}
        }
    }

    fn fail(&mut self, out: &mut Decoded, why: &'static str) {
        out.reply
            .extend_from_slice(&close_frame(CLOSE_PROTOCOL_ERROR));
        out.end = Some(End::Violation(why));
        self.ended = true;
    }
}

/// An unmasked frame (FIN set) of `opcode` carrying `payload`.
fn frame_bytes(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 10);
    f.push(0x80 | opcode);
    match payload.len() {
        n @ 0..=125 => f.push(n as u8),
        n @ 126..=0xFFFF => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(payload);
    f
}

/// A Close frame with status `code`.
pub fn close_frame(code: u16) -> Vec<u8> {
    frame_bytes(OP_CLOSE, &code.to_be_bytes())
}

/// The server-to-client half: IRC bytes in, one frame per line out. Its state survives a hot reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encoder {
    pub mode: Mode,
    /// The start of a line whose end has not been sent yet.
    #[serde(with = "serde_bytes")]
    partial: Vec<u8>,
}

impl Encoder {
    pub fn new(mode: Mode) -> Encoder {
        Encoder {
            mode,
            partial: Vec::new(),
        }
    }

    /// Frames every complete line of what was sent so far and `data`.
    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = data;
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let (line, tail) = rest.split_at(nl + 1);
            rest = tail;
            if self.partial.is_empty() {
                self.frame_line(line, &mut out);
            } else {
                let mut whole = std::mem::take(&mut self.partial);
                whole.extend_from_slice(line);
                self.frame_line(&whole, &mut out);
            }
        }
        self.partial.extend_from_slice(rest);
        out
    }

    /// A single complete line, framed (the shutdown `ERROR`).
    pub fn frame_line_once(mode: Mode, line: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Encoder::new(mode).frame_line(line, &mut out);
        out
    }

    fn frame_line(&self, line: &[u8], out: &mut Vec<u8>) {
        let mut line = line;
        while let [head @ .., b'\r' | b'\n'] = line {
            line = head;
        }
        if line.is_empty() {
            return;
        }
        match self.mode {
            Mode::Binary => out.extend_from_slice(&frame_bytes(OP_BINARY, line)),
            Mode::Text => out.extend_from_slice(&frame_bytes(OP_TEXT, &sanitize_utf8(line))),
        }
    }
}

/// `input` as UTF-8: every byte that does not start a valid sequence becomes U+FFFD (ircu2 `sanitize_utf8`: one
/// replacement per invalid byte; overlong forms and surrogates are invalid).
pub fn sanitize_utf8(input: &[u8]) -> Vec<u8> {
    const REPL: &[u8] = "\u{FFFD}".as_bytes();
    let cont = |b: Option<&u8>, lo: u8, hi: u8| b.is_some_and(|&b| (lo..=hi).contains(&b));
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let c0 = input[i];
        let (c1, c2, c3) = (input.get(i + 1), input.get(i + 2), input.get(i + 3));
        let n = match c0 {
            0x00..=0x7F => 1,
            0xC2..=0xDF if cont(c1, 0x80, 0xBF) => 2,
            0xE0 if cont(c1, 0xA0, 0xBF) && cont(c2, 0x80, 0xBF) => 3,
            0xE1..=0xEC | 0xEE..=0xEF if cont(c1, 0x80, 0xBF) && cont(c2, 0x80, 0xBF) => 3,
            0xED if cont(c1, 0x80, 0x9F) && cont(c2, 0x80, 0xBF) => 3,
            0xF0 if cont(c1, 0x90, 0xBF) && cont(c2, 0x80, 0xBF) && cont(c3, 0x80, 0xBF) => 4,
            0xF1..=0xF3 if cont(c1, 0x80, 0xBF) && cont(c2, 0x80, 0xBF) && cont(c3, 0x80, 0xBF) => {
                4
            }
            0xF4 if cont(c1, 0x80, 0x8F) && cont(c2, 0x80, 0xBF) && cont(c3, 0x80, 0xBF) => 4,
            _ => 0,
        };
        if n == 0 {
            out.extend_from_slice(REPL);
            i += 1;
        } else {
            out.extend_from_slice(&input[i..i + n]);
            i += n;
        }
    }
    out
}

/// A masked client frame, for tests (here and in the runtime's).
#[cfg(test)]
pub fn client_frame(fin: bool, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut f = frame_bytes(opcode, payload);
    if !fin {
        f[0] &= 0x7F;
    }
    let at = header_len(f[1]);
    f[1] |= 0x80;
    let body: Vec<u8> = f.split_off(at);
    f.extend_from_slice(&mask);
    f.extend(body.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

/// Decodes server frames (unmasked), for tests: `(opcode, payload)` of each complete frame, and the bytes left.
#[cfg(test)]
pub fn server_frames(mut buf: &[u8]) -> (Vec<(u8, Vec<u8>)>, Vec<u8>) {
    let mut frames = Vec::new();
    loop {
        if buf.len() < 2 {
            break;
        }
        assert_eq!(buf[1] & 0x80, 0, "server frames are not masked");
        let (len, at) = match buf[1] & 0x7F {
            126 if buf.len() >= 4 => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
            127 if buf.len() >= 10 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[2..10]);
                (usize::try_from(u64::from_be_bytes(b)).expect("len"), 10)
            }
            126 | 127 => break,
            n => (usize::from(n), 2),
        };
        if buf.len() < at + len {
            break;
        }
        frames.push((buf[0] & 0x0F, buf[at..at + len].to_vec()));
        buf = &buf[at + len..];
    }
    (frames, buf.to_vec())
}

#[cfg(test)]
#[path = "ws/tests.rs"]
mod tests;
