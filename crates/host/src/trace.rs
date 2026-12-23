//! Mesh frame tracing (`test-control` builds only): one log line per frame sent or received on
//! any link, decoded, and one per step in the life of a mesh connection.
//!
//! Traces show private messages and every user's details, so this module, the `trace_frames`
//! key of `node.toml`, the `IRCU3_TRACE_FRAMES` / `IRCU3_TRACE_FULL` variables and the admin
//! `/trace` endpoint exist only with the `test-control` cargo feature.
//!
//! Lines go to the tracing target [`TARGET`] (`ircu3::s2s`), which `main` routes to stderr on its
//! own, apart from the ordinary log on stdout. The message of each line is
//!
//! ```text
//! <local> → <peer> link=<id> <Kind> <content>     (frame sent)
//! <local> ← <peer> link=<id> <Kind> <content>     (frame received)
//! <local> • <peer> link=<id|-> <Kind> <content>   (connection lifecycle)
//! ```
//!
//! where `<content>` is the frame body as JSON. Snapshot chunks and the opaque payloads of remote
//! query frames (`Query`, `QueryReply`) are summarised (size, a SHA-256 prefix and the first bytes)
//! unless full tracing is on.
//!
//! Lifecycle kinds, each with a JSON object as content:
//!
//! - `Connect`: a dial's TCP connection is up, or a connection was accepted (`dir`, `local`,
//!   `remote`; a dial also names the configured `address`). `<peer>` is the member dialled, `?`
//!   for an accepted connection (not identified yet), and `link=-`.
//! - `TlsHandshake`: the transport authenticated the peer (`version`, `cipher_suite`, `alpn`,
//!   `peer_cert_sha256` and `peer_key_sha256`, the `pinned_member` it matched, `pin_matched`, `ms` since `Connect`).
//!   `Handshake` instead for a transport without TLS (tests only).
//! - `HandshakeFailed`: the dial, the handshake or the admission of the peer failed (`stage`:
//!   `connect`, `handshake`, `identify` or `admit`; `error`; `ms`).
//! - `LinkUp`: the link got its id (`link=<id>`), just before its version `Preamble` is sent (traced as a frame
//!   line, `Preamble {"min_protocol", "max_protocol", "build"}`; the `Hello` follows the peer's).
//! - `LinkDown`: the link is gone (`reason`, `up_ms`).
//!
//! The link byte streams are split into frames by a [`FrameSplitter`] per link and direction,
//! which follows the length prefixes even while tracing is off, so that switching tracing on at
//! run time starts at the next frame boundary.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ircu3_node::frame::{
    Frame, FrameDecoder, MAX_FRAME_LEN, Preamble, ProtocolRange, ProtocolVersion,
};
use ircu3_node::io::LinkId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::runtime::{ConnEnds, TlsInfo};

/// Tracing target of frame lines.
pub const TARGET: &str = "ircu3::s2s";
/// Environment variable that switches frame tracing on at start (`1`, `true`, `yes`, `on`).
pub const ENV_FRAMES: &str = "IRCU3_TRACE_FRAMES";
/// Environment variable that switches full tracing (snapshot chunk data in full) on at start.
pub const ENV_FULL: &str = "IRCU3_TRACE_FULL";
/// Bytes of a snapshot chunk shown in a summary.
const HEAD_BYTES: usize = 16;
/// Hex digits of the SHA-256 shown in a snapshot chunk summary.
const HASH_HEX: usize = 16;
/// Bytes of the length prefix.
const LEN_PREFIX: usize = 4;

/// Whether an environment value switches a flag on: `1`, `true`, `yes` or `on`, any case.
pub fn env_flag(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        let v = v.trim();
        ["1", "true", "yes", "on"]
            .iter()
            .any(|on| v.eq_ignore_ascii_case(on))
    })
}

/// What is traced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSettings {
    /// One line per mesh frame.
    pub frames: bool,
    /// Snapshot chunk data in full instead of summarised.
    #[serde(default)]
    pub full: bool,
}

/// The trace settings shared by the actor and the admin API.
#[derive(Debug, Default)]
pub struct TraceSwitch {
    frames: AtomicBool,
    full: AtomicBool,
}

impl TraceSwitch {
    pub fn new(settings: TraceSettings) -> TraceSwitch {
        let switch = TraceSwitch::default();
        switch.set(settings);
        switch
    }

    pub fn get(&self) -> TraceSettings {
        TraceSettings {
            frames: self.frames.load(Ordering::Relaxed),
            full: self.full.load(Ordering::Relaxed),
        }
    }

    pub fn set(&self, settings: TraceSettings) {
        self.frames.store(settings.frames, Ordering::Relaxed);
        self.full.store(settings.full, Ordering::Relaxed);
    }
}

/// Which way a frame went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Sent,
    Received,
}

impl Direction {
    pub fn arrow(self) -> &'static str {
        match self {
            Direction::Sent => "→",
            Direction::Received => "←",
        }
    }
}

/// Splits one direction of a link's byte stream into whole frames (length prefix included).
/// Frames that start while capturing is off are skipped, not buffered.
#[derive(Debug, Default)]
pub struct FrameSplitter {
    /// Bytes of the current length prefix seen so far (between frames).
    head: Vec<u8>,
    /// Body bytes still to come of the current frame, once its prefix is complete.
    remaining: Option<usize>,
    /// The current frame, when it is captured.
    frame: Option<Vec<u8>>,
    /// A length prefix out of range: the stream is garbage from here on (the node closes it).
    broken: bool,
}

impl FrameSplitter {
    /// Feeds `data`; returns the frames it completed that started while `capture` was true.
    pub fn push(&mut self, mut data: &[u8], capture: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !data.is_empty() && !self.broken {
            let Some(remaining) = self.remaining else {
                let take = (LEN_PREFIX - self.head.len()).min(data.len());
                self.head.extend_from_slice(&data[..take]);
                data = &data[take..];
                if let Ok(prefix) = <[u8; LEN_PREFIX]>::try_from(self.head.as_slice()) {
                    let len = u32::from_be_bytes(prefix);
                    if !(2..=MAX_FRAME_LEN).contains(&len) {
                        self.broken = true;
                        break;
                    }
                    self.remaining = Some(len as usize);
                    let head = std::mem::take(&mut self.head);
                    self.frame = capture.then_some(head);
                }
                continue;
            };
            let take = remaining.min(data.len());
            if let Some(frame) = &mut self.frame {
                frame.extend_from_slice(&data[..take]);
            }
            data = &data[take..];
            if remaining == take {
                self.remaining = None;
                out.extend(self.frame.take());
            } else {
                self.remaining = Some(remaining - take);
            }
        }
        out
    }
}

/// The frame kind's name.
pub fn kind_name(frame: &Frame) -> &'static str {
    match frame {
        Frame::Hello(_) => "Hello",
        Frame::Event(_) => "Event",
        Frame::Ack(_) => "Ack",
        // Kind 4: a digest of beacons since protocol version 2 (split-semantics.md Addendum B); the tap tools
        // still call it the beacon frame.
        Frame::Digest(_) => "Beacon",
        Frame::ReplayRequest(_) => "ReplayRequest",
        Frame::SnapshotRequest(_) => "SnapshotRequest",
        Frame::Snapshot(_) => "Snapshot",
        Frame::Bye(_) => "Bye",
        Frame::Message(_) => "Message",
        Frame::Query(_) => "Query",
        Frame::QueryReply(_) => "QueryReply",
        Frame::Echo(_) => "Echo",
        Frame::Protocol(_) => "Protocol",
        Frame::MsgPositions(_) => "MsgPositions",
    }
}

/// The frame body as JSON (Debug if it does not serialize). Snapshot chunk data is summarised
/// unless `full`.
pub fn render_body(frame: &Frame, full: bool) -> String {
    fn json<T: Serialize + std::fmt::Debug>(body: &T) -> String {
        serde_json::to_string(body).unwrap_or_else(|_| format!("{body:?}"))
    }
    match frame {
        Frame::Hello(b) => json(b),
        Frame::Event(b) => json(b),
        Frame::Ack(b) => json(b),
        Frame::Digest(b) => json(b),
        Frame::ReplayRequest(b) => json(b),
        Frame::SnapshotRequest(b) => json(b),
        Frame::Snapshot(c) => {
            let mut v = json!({
                "request_id": c.request_id,
                "index": c.index,
                "total": c.total,
            });
            add_bytes(&mut v, "data", &c.data, full);
            v.to_string()
        }
        Frame::Bye(b) => json(b),
        Frame::Message(b) => json(b),
        Frame::Query(q) => {
            let mut v = json!({
                "origin": q.origin,
                "id": q.id,
                "to": q.to,
                "ttl": q.ttl,
            });
            add_bytes(&mut v, "payload", &q.payload, full);
            v.to_string()
        }
        Frame::QueryReply(r) => {
            let mut v = json!({
                "origin": r.origin,
                "to": r.to,
                "id": r.id,
                "ttl": r.ttl,
            });
            add_bytes(&mut v, "payload", &r.payload, full);
            v.to_string()
        }
        Frame::Echo(b) => json(b),
        Frame::Protocol(b) => json(b),
        Frame::MsgPositions(b) => json(b),
    }
}

/// Adds `bytes` (the length) and, if `full`, `data` under `key` in hex, else a SHA-256 prefix (`sha256`) and the
/// first bytes (`head`).
fn add_bytes(v: &mut Value, key: &str, data: &[u8], full: bool) {
    v["bytes"] = data.len().into();
    if full {
        v[key] = hex::encode(data).into();
    } else {
        let digest = hex::encode(Sha256::digest(data));
        v["sha256"] = digest[..HASH_HEX].into();
        v["head"] = hex::encode(&data[..data.len().min(HEAD_BYTES)]).into();
    }
}

/// `<kind> <content>` of one whole frame (length prefix included): a link's version preamble, or a frame of the
/// protocol version its version byte names.
pub fn render_frame(bytes: &[u8], full: bool) -> String {
    if let Some(p) = Preamble::parse(bytes) {
        return format!(
            "Preamble {}",
            json!({ "min_protocol": p.protocols.min.0, "max_protocol": p.protocols.max.0, "build": p.build })
        );
    }
    let build = ProtocolRange::BUILD.min..=ProtocolRange::BUILD.max;
    let version = bytes
        .get(LEN_PREFIX)
        .map(|&v| ProtocolVersion(u16::from(v)))
        .filter(|v| build.contains(v))
        .unwrap_or(ProtocolVersion::CURRENT);
    let mut decoder = FrameDecoder::at(version);
    decoder.push(bytes);
    match decoder.next_frame() {
        Ok(Some(frame)) => format!("{} {}", kind_name(&frame), render_body(&frame, full)),
        Ok(None) => format!(
            "Undecodable {}",
            json!({ "bytes": bytes.len(), "error": "incomplete frame" })
        ),
        Err(e) => format!(
            "Undecodable {}",
            json!({ "bytes": bytes.len(), "error": e.to_string() })
        ),
    }
}

/// One trace line's message.
pub fn line(
    local: &str,
    dir: Direction,
    peer: &str,
    link: LinkId,
    bytes: &[u8],
    full: bool,
) -> String {
    format!(
        "{local} {} {peer} link={} {}",
        dir.arrow(),
        link.0,
        render_frame(bytes, full)
    )
}

/// Token in place of the arrow on connection lifecycle lines.
pub const LIFECYCLE: &str = "•";
/// Peer of a lifecycle line about an accepted connection whose peer is not identified yet.
pub const UNKNOWN_PEER: &str = "?";

/// One lifecycle line's message: `<local> • <peer> link=<id|-> <kind> <body>`.
pub fn lifecycle_line(
    local: &str,
    peer: &str,
    link: Option<LinkId>,
    kind: &str,
    body: &Value,
) -> String {
    let link = link.map_or_else(|| "-".to_string(), |l| l.0.to_string());
    format!("{local} {LIFECYCLE} {peer} link={link} {kind} {body}")
}

/// Milliseconds with microsecond precision.
fn millis(d: Duration) -> f64 {
    (d.as_secs_f64() * 1_000_000.0).round() / 1_000.0
}

/// `{"dir", "local", "remote"}` of a connection.
fn ends_body(ends: &ConnEnds) -> Value {
    json!({
        "dir": ends.side.as_str(),
        "local": ends.local.map(|a| a.to_string()),
        "remote": ends.remote,
    })
}

/// `Connect` content; `address` is the configured address of a dialled member.
pub fn connect_body(ends: &ConnEnds, address: Option<&str>) -> Value {
    let mut v = ends_body(ends);
    if let Some(a) = address {
        v["address"] = a.into();
    }
    v
}

/// Kind and content of a completed handshake that authenticated `member`.
pub fn handshake_body(
    ends: &ConnEnds,
    member: &str,
    tls: Option<&TlsInfo>,
    elapsed: Duration,
) -> (&'static str, Value) {
    let mut v = ends_body(ends);
    let kind = match tls {
        Some(t) => {
            v["version"] = t.version.clone().into();
            v["cipher_suite"] = t.cipher_suite.clone().into();
            v["alpn"] = t.alpn.clone().into();
            v["peer_cert_sha256"] = t.peer_cert_sha256.clone().into();
            v["peer_key_sha256"] = t.peer_key_sha256.clone().into();
            v["pinned_member"] = member.into();
            v["pin_matched"] = true.into();
            "TlsHandshake"
        }
        None => {
            v["member"] = member.into();
            "Handshake"
        }
    };
    v["ms"] = millis(elapsed).into();
    (kind, v)
}

/// `HandshakeFailed` content.
pub fn failed_body(ends: &ConnEnds, stage: &str, error: &str, elapsed: Duration) -> Value {
    let mut v = ends_body(ends);
    v["stage"] = stage.into();
    v["error"] = error.into();
    v["ms"] = millis(elapsed).into();
    v
}

/// `LinkUp` content.
pub fn link_up_body(ends: &ConnEnds) -> Value {
    ends_body(ends)
}

/// `LinkDown` content.
pub fn link_down_body(reason: &str, up_for: Duration) -> Value {
    json!({ "reason": reason, "up_ms": millis(up_for) })
}

/// Lifecycle lines of mesh connections, for the dial and accept tasks and the actor. Lines are
/// written only while frame tracing is on; each method also returns the line it wrote.
#[derive(Debug, Clone)]
pub struct ConnTrace {
    local: Arc<str>,
    switch: Arc<TraceSwitch>,
}

impl ConnTrace {
    pub fn new(local: &str, switch: Arc<TraceSwitch>) -> ConnTrace {
        ConnTrace {
            local: local.into(),
            switch,
        }
    }

    fn emit(
        &self,
        peer: Option<&str>,
        link: Option<LinkId>,
        body: impl FnOnce() -> (&'static str, Value),
    ) -> Option<String> {
        if !self.switch.get().frames {
            return None;
        }
        let (kind, body) = body();
        let line = lifecycle_line(&self.local, peer.unwrap_or(UNKNOWN_PEER), link, kind, &body);
        tracing::info!(target: TARGET, "{line}");
        Some(line)
    }

    /// A dial's TCP connection to `peer` (configured at `address`) is up, or a connection was
    /// accepted (`peer` none).
    pub fn connect(
        &self,
        peer: Option<&str>,
        ends: &ConnEnds,
        address: Option<&str>,
    ) -> Option<String> {
        self.emit(peer, None, || ("Connect", connect_body(ends, address)))
    }

    /// The transport authenticated `member`, `elapsed` after `Connect`.
    pub fn handshake(
        &self,
        member: &str,
        ends: &ConnEnds,
        tls: Option<&TlsInfo>,
        elapsed: Duration,
    ) -> Option<String> {
        self.emit(Some(member), None, || {
            handshake_body(ends, member, tls, elapsed)
        })
    }

    /// The connection failed at `stage` before it became a link.
    pub fn handshake_failed(
        &self,
        peer: Option<&str>,
        ends: &ConnEnds,
        stage: &str,
        error: &str,
        elapsed: Duration,
    ) -> Option<String> {
        self.emit(peer, None, || {
            ("HandshakeFailed", failed_body(ends, stage, error, elapsed))
        })
    }
}

/// One traced link.
#[derive(Debug)]
struct Traced {
    peer: String,
    since: Instant,
    sent: FrameSplitter,
    received: FrameSplitter,
}

/// Per-link frame tracing state of the actor.
#[derive(Debug)]
pub struct LinkTracer {
    local: String,
    switch: Arc<TraceSwitch>,
    conn: ConnTrace,
    links: BTreeMap<LinkId, Traced>,
}

impl LinkTracer {
    pub fn new(local: &str, switch: Arc<TraceSwitch>) -> LinkTracer {
        LinkTracer {
            local: local.to_string(),
            conn: ConnTrace::new(local, switch.clone()),
            switch,
            links: BTreeMap::new(),
        }
    }

    /// Lifecycle tracing for the connection tasks.
    pub fn conn(&self) -> ConnTrace {
        self.conn.clone()
    }

    /// Starts following `link` to `peer`; returns the `LinkUp` line, if tracing is on.
    pub fn link_up(&mut self, link: LinkId, peer: String, ends: &ConnEnds) -> Option<String> {
        let line = self
            .conn
            .emit(Some(&peer), Some(link), || ("LinkUp", link_up_body(ends)));
        let traced = Traced {
            peer,
            since: Instant::now(),
            sent: FrameSplitter::default(),
            received: FrameSplitter::default(),
        };
        self.links.insert(link, traced);
        line
    }

    /// Stops following `link`; returns the `LinkDown` line, if tracing is on.
    pub fn link_down(&mut self, link: LinkId, reason: &str) -> Option<String> {
        let traced = self.links.remove(&link)?;
        self.conn.emit(Some(&traced.peer), Some(link), || {
            ("LinkDown", link_down_body(reason, traced.since.elapsed()))
        })
    }

    /// Follows `data` going `dir` on `link` and returns the trace lines of the frames it
    /// completed (none while tracing is off).
    pub fn lines(&mut self, link: LinkId, dir: Direction, data: &[u8]) -> Vec<String> {
        let settings = self.switch.get();
        let Some(traced) = self.links.get_mut(&link) else {
            return Vec::new();
        };
        let splitter = match dir {
            Direction::Sent => &mut traced.sent,
            Direction::Received => &mut traced.received,
        };
        splitter
            .push(data, settings.frames)
            .iter()
            .map(|frame| line(&self.local, dir, &traced.peer, link, frame, settings.full))
            .collect()
    }

    /// [`lines`](Self::lines), logged to [`TARGET`].
    pub fn observe(&mut self, link: LinkId, dir: Direction, data: &[u8]) {
        for l in self.lines(link, dir, data) {
            tracing::info!(target: TARGET, "{l}");
        }
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::ids::{Incarnation, OriginId, ServerId};
    use ircu3_node::frame::{Ack, Bye, QueryFrame, QueryReplyFrame, SnapshotChunk};
    use ircu3_node::io::RequestId;

    use super::*;
    use crate::runtime::ConnSide;

    fn dialled() -> ConnEnds {
        ConnEnds {
            side: ConnSide::Dial,
            local: Some("10.0.0.1:40000".parse().expect("addr")),
            remote: "10.0.0.2:4000".into(),
        }
    }

    fn tls_info() -> TlsInfo {
        TlsInfo {
            version: "TLSv1_3".into(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
            alpn: None,
            peer_cert_sha256: "ab".repeat(32),
            peer_key_sha256: "cd".repeat(32),
        }
    }

    fn on() -> Arc<TraceSwitch> {
        Arc::new(TraceSwitch::new(TraceSettings {
            frames: true,
            full: false,
        }))
    }

    /// The JSON content of a line whose prefix is `head`.
    fn content(line: &str, head: &str) -> Value {
        let rest = line
            .strip_prefix(head)
            .unwrap_or_else(|| panic!("{line:?} does not start with {head:?}"));
        serde_json::from_str(rest).expect("JSON content")
    }

    #[test]
    fn lifecycle_lines_have_the_frame_line_shape() {
        let body = json!({"a": 1});
        assert_eq!(
            lifecycle_line("hub1", "hub2", Some(LinkId(4)), "LinkUp", &body),
            r#"hub1 • hub2 link=4 LinkUp {"a":1}"#
        );
        assert_eq!(
            lifecycle_line("hub1", UNKNOWN_PEER, None, "Connect", &body),
            r#"hub1 • ? link=- Connect {"a":1}"#
        );
    }

    #[test]
    fn connect_names_both_ends_and_the_configured_address() {
        let v = connect_body(&dialled(), Some("hub2.test:4000"));
        assert_eq!(
            v,
            json!({"dir": "dial", "local": "10.0.0.1:40000", "remote": "10.0.0.2:4000",
                   "address": "hub2.test:4000"})
        );
        let accepted = ConnEnds {
            side: ConnSide::Accept,
            ..dialled()
        };
        let v = connect_body(&accepted, None);
        assert_eq!(v["dir"], "accept");
        assert!(v.get("address").is_none());
        // A dial that never connected has no local address.
        let unconnected = ConnEnds {
            local: None,
            ..dialled()
        };
        assert_eq!(connect_body(&unconnected, None)["local"], Value::Null);
    }

    #[test]
    fn tls_handshake_reports_what_was_negotiated_and_the_pin() {
        let (kind, v) = handshake_body(
            &dialled(),
            "hub2",
            Some(&tls_info()),
            Duration::from_micros(3_250),
        );
        assert_eq!(kind, "TlsHandshake");
        assert_eq!(v["version"], "TLSv1_3");
        assert_eq!(v["cipher_suite"], "TLS13_AES_256_GCM_SHA384");
        assert_eq!(v["alpn"], Value::Null);
        assert_eq!(v["peer_cert_sha256"], "ab".repeat(32));
        assert_eq!(v["peer_key_sha256"], "cd".repeat(32));
        assert_eq!(v["pinned_member"], "hub2");
        assert_eq!(v["pin_matched"], true);
        assert_eq!(v["ms"], 3.25);
        assert_eq!(v["dir"], "dial");
        let (kind, v) = handshake_body(&dialled(), "hub2", None, Duration::ZERO);
        assert_eq!(kind, "Handshake");
        assert_eq!(v["member"], "hub2");
        assert!(v.get("version").is_none());
    }

    #[test]
    fn failures_and_link_down_carry_their_reason() {
        let v = failed_body(
            &dialled(),
            "handshake",
            "bad cert",
            Duration::from_millis(2),
        );
        assert_eq!(v["stage"], "handshake");
        assert_eq!(v["error"], "bad cert");
        assert_eq!(v["ms"], 2.0);
        assert_eq!(
            link_down_body("eof", Duration::from_millis(1500)),
            json!({"reason": "eof", "up_ms": 1500.0})
        );
    }

    #[test]
    fn conn_trace_writes_only_while_tracing_is_on() {
        let switch = on();
        let t = ConnTrace::new("hub1", switch.clone());
        let line = t
            .connect(Some("hub2"), &dialled(), Some("hub2.test:4000"))
            .expect("on");
        assert_eq!(content(&line, "hub1 • hub2 link=- Connect ")["dir"], "dial");
        let line = t
            .handshake("hub2", &dialled(), Some(&tls_info()), Duration::ZERO)
            .expect("on");
        assert!(
            line.starts_with("hub1 • hub2 link=- TlsHandshake {"),
            "{line}"
        );
        let line = t
            .handshake_failed(None, &dialled(), "admit", "not a neighbour", Duration::ZERO)
            .expect("on");
        assert_eq!(
            content(&line, "hub1 • ? link=- HandshakeFailed ")["error"],
            "not a neighbour"
        );
        switch.set(TraceSettings::default());
        assert_eq!(t.connect(None, &dialled(), None), None);
    }

    #[test]
    fn link_tracer_brackets_a_link_with_up_and_down() {
        let switch = on();
        let mut t = LinkTracer::new("hub1", switch.clone());
        let up = t.link_up(LinkId(5), "hub2".into(), &dialled()).expect("on");
        assert_eq!(
            content(&up, "hub1 • hub2 link=5 LinkUp ")["remote"],
            "10.0.0.2:4000"
        );
        let down = t
            .link_down(LinkId(5), "closed by node: duplicate hello")
            .expect("on");
        let v = content(&down, "hub1 • hub2 link=5 LinkDown ");
        assert_eq!(v["reason"], "closed by node: duplicate hello");
        assert!(v["up_ms"].as_f64().is_some_and(|ms| ms >= 0.0), "{v}");
        // Unknown link: nothing.
        assert_eq!(t.link_down(LinkId(5), "eof"), None);
        // Off: the link is followed but nothing is written.
        switch.set(TraceSettings::default());
        assert_eq!(t.link_up(LinkId(6), "hub2".into(), &dialled()), None);
        assert_eq!(t.link_down(LinkId(6), "eof"), None);
    }

    fn ack(seq: u64) -> Frame {
        Frame::Ack(Ack {
            origin: OriginId {
                server: ServerId(2),
                incarnation: Incarnation(7),
            },
            seq,
        })
    }

    fn chunk(data: Vec<u8>) -> Frame {
        Frame::Snapshot(SnapshotChunk {
            request_id: 9,
            index: 0,
            total: 1,
            data,
        })
    }

    #[test]
    fn env_flag_accepts_common_true_values() {
        for on in ["1", "true", "TRUE", "yes", "On", " 1 "] {
            assert!(env_flag(Some(on)), "{on:?}");
        }
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("2"),
        ] {
            assert!(!env_flag(off), "{off:?}");
        }
    }

    #[test]
    fn switch_round_trips_settings() {
        let s = TraceSwitch::new(TraceSettings {
            frames: true,
            full: false,
        });
        assert_eq!(
            s.get(),
            TraceSettings {
                frames: true,
                full: false
            }
        );
        s.set(TraceSettings {
            frames: false,
            full: true,
        });
        assert_eq!(
            s.get(),
            TraceSettings {
                frames: false,
                full: true
            }
        );
    }

    #[test]
    fn splitter_reassembles_frames_split_anywhere() {
        let a = ack(1).encode();
        let b = Frame::Bye(Bye {
            reason: "bye".into(),
        })
        .encode();
        let stream = [a.clone(), b.clone()].concat();
        for cut in 0..=stream.len() {
            let mut s = FrameSplitter::default();
            let mut got = s.push(&stream[..cut], true);
            got.extend(s.push(&stream[cut..], true));
            assert_eq!(got, vec![a.clone(), b.clone()], "cut at {cut}");
        }
        // Byte by byte.
        let mut s = FrameSplitter::default();
        let got: Vec<_> = stream.iter().flat_map(|b| s.push(&[*b], true)).collect();
        assert_eq!(got, vec![a, b]);
    }

    #[test]
    fn splitter_skips_frames_started_while_off_and_stays_aligned() {
        let a = ack(1).encode();
        let b = ack(2).encode();
        let mut s = FrameSplitter::default();
        // Half of `a` while off, then capturing: `a` is not reported, `b` is.
        let half = a.len() / 2;
        assert!(s.push(&a[..half], false).is_empty());
        let got = s.push(&[&a[half..], &b[..]].concat(), true);
        assert_eq!(got, vec![b]);
    }

    #[test]
    fn splitter_gives_up_on_an_out_of_range_length() {
        let mut s = FrameSplitter::default();
        let mut bad = (MAX_FRAME_LEN + 1).to_be_bytes().to_vec();
        bad.extend(ack(1).encode());
        assert!(s.push(&bad, true).is_empty());
        assert!(s.push(&ack(2).encode(), true).is_empty());
    }

    #[test]
    fn small_frames_render_as_json() {
        let line = render_frame(&ack(5).encode(), false);
        let (kind, body) = line.split_once(' ').expect("kind and body");
        assert_eq!(kind, "Ack");
        let v: serde_json::Value = serde_json::from_str(body).expect("JSON body");
        assert_eq!(v["seq"], 5);
        assert!(v["origin"].is_string(), "{v}");
    }

    #[test]
    fn snapshot_chunks_are_summarised_unless_full() {
        let data: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let bytes = chunk(data.clone()).encode();
        let summary = render_frame(&bytes, false);
        let body: serde_json::Value =
            serde_json::from_str(summary.strip_prefix("Snapshot ").expect("kind")).expect("JSON");
        assert_eq!(body["bytes"], 4096);
        assert_eq!(body["request_id"], 9);
        assert_eq!(body["head"], hex::encode(&data[..16]));
        let digest = hex::encode(Sha256::digest(&data));
        assert_eq!(body["sha256"], digest[..16]);
        assert!(body.get("data").is_none());
        assert!(summary.len() < 300, "{summary}");

        let full = render_frame(&bytes, true);
        let body: serde_json::Value =
            serde_json::from_str(full.strip_prefix("Snapshot ").expect("kind")).expect("JSON");
        assert_eq!(body["data"], hex::encode(&data));
        assert!(body.get("sha256").is_none());
    }

    /// The remote query frames (kinds 10 and 11) get their names, routing fields and a payload summary
    /// (in full with full tracing).
    #[test]
    fn query_frames_render_with_a_payload_summary() {
        let origin = |s| OriginId {
            server: ServerId(s),
            incarnation: Incarnation(7),
        };
        let payload: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let query = Frame::Query(QueryFrame {
            origin: origin(1),
            id: RequestId(9),
            to: ServerId(3),
            ttl: 4,
            payload: payload.clone(),
        });
        assert_eq!(kind_name(&query), "Query");
        let line = render_frame(&query.encode(), false);
        let v: serde_json::Value =
            serde_json::from_str(line.strip_prefix("Query ").expect("kind")).expect("JSON");
        assert_eq!(v["origin"], "1:7");
        assert_eq!(
            (v["id"].clone(), v["to"].clone(), v["ttl"].clone()),
            (9.into(), 3.into(), 4.into())
        );
        assert_eq!(v["bytes"], 1000);
        assert_eq!(v["head"], hex::encode(&payload[..16]));
        assert!(v.get("payload").is_none());

        let reply = Frame::QueryReply(QueryReplyFrame {
            origin: origin(3),
            to: origin(1),
            id: RequestId(9),
            ttl: 2,
            payload: b"ok".to_vec(),
        });
        assert_eq!(kind_name(&reply), "QueryReply");
        let line = render_frame(&reply.encode(), true);
        let v: serde_json::Value =
            serde_json::from_str(line.strip_prefix("QueryReply ").expect("kind")).expect("JSON");
        assert_eq!(
            (v["origin"].clone(), v["to"].clone()),
            ("3:7".into(), "1:7".into())
        );
        assert_eq!(v["payload"], hex::encode(b"ok"));
        assert!(v.get("sha256").is_none());
    }

    #[test]
    fn short_snapshot_chunks_show_all_their_bytes_as_head() {
        let body = render_frame(&chunk(vec![1, 2, 3]).encode(), false);
        assert!(body.contains(r#""head":"010203""#), "{body}");
    }

    #[test]
    fn preambles_are_rendered_and_split_like_frames() {
        let bytes = Preamble {
            protocols: ProtocolRange::BUILD,
            build: "ircu3 9.9".into(),
        }
        .encode();
        let line = render_frame(&bytes, false);
        assert_eq!(
            line,
            format!(
                r#"Preamble {{"build":"ircu3 9.9","max_protocol":{},"min_protocol":{}}}"#,
                ProtocolRange::BUILD.max.0,
                ProtocolRange::BUILD.min.0
            )
        );
        let mut stream = bytes.clone();
        stream.extend(ack(1).encode());
        let mut s = FrameSplitter::default();
        assert_eq!(s.push(&stream, true), [bytes, ack(1).encode()]);
        // A frame of a protocol this build does not speak is reported, not misread.
        let mut old = ack(1).encode();
        old[LEN_PREFIX] = 250;
        assert!(
            render_frame(&old, false).contains("bad protocol version 250"),
            "{}",
            render_frame(&old, false)
        );
    }

    #[test]
    fn undecodable_frames_are_reported() {
        // Kind Ack with an empty body.
        let bytes = [0, 0, 0, 2, ircu3_node::frame::PROTOCOL_VERSION, 3];
        let line = render_frame(&bytes, false);
        assert!(line.starts_with("Undecodable {"), "{line}");
        assert!(line.contains("decode"), "{line}");
    }

    #[test]
    fn every_kind_has_a_name() {
        let names: Vec<_> = [ack(1), chunk(vec![])].iter().map(kind_name).collect();
        assert_eq!(names, ["Ack", "Snapshot"]);
    }

    #[test]
    fn renegotiation_frames_render_as_protocol() {
        use ircu3_node::frame::ProtocolFrame;
        let offer = Frame::Protocol(ProtocolFrame::Offer(ProtocolRange::BUILD));
        assert_eq!(
            render_frame(&offer.encode(), false),
            format!(
                r#"Protocol {{"Offer":{{"min":{},"max":{}}}}}"#,
                ProtocolRange::BUILD.min.0,
                ProtocolRange::BUILD.max.0
            )
        );
        let accept = Frame::Protocol(ProtocolFrame::Accept(ProtocolVersion(2)));
        assert_eq!(
            render_frame(&accept.encode(), false),
            r#"Protocol {"Accept":2}"#
        );
    }

    #[test]
    fn tracer_lines_name_both_ends_link_and_direction() {
        let switch = Arc::new(TraceSwitch::new(TraceSettings {
            frames: true,
            full: false,
        }));
        let mut t = LinkTracer::new("hub1", switch.clone());
        t.link_up(LinkId(3), "hub2".into(), &dialled());
        let sent = t.lines(LinkId(3), Direction::Sent, &ack(1).encode());
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0].starts_with("hub1 → hub2 link=3 Ack {"),
            "{}",
            sent[0]
        );
        let got = t.lines(LinkId(3), Direction::Received, &ack(2).encode());
        assert!(got[0].starts_with("hub1 ← hub2 link=3 Ack {"), "{}", got[0]);
        // Unknown link: nothing.
        assert!(
            t.lines(LinkId(4), Direction::Sent, &ack(1).encode())
                .is_empty()
        );
        // Off: nothing, but the stream stays aligned for when it is switched on again.
        switch.set(TraceSettings::default());
        assert!(
            t.lines(LinkId(3), Direction::Sent, &ack(3).encode())
                .is_empty()
        );
        switch.set(TraceSettings {
            frames: true,
            full: false,
        });
        assert_eq!(
            t.lines(LinkId(3), Direction::Sent, &ack(4).encode()).len(),
            1
        );
        t.link_down(LinkId(3), "eof");
        assert!(
            t.lines(LinkId(3), Direction::Sent, &ack(5).encode())
                .is_empty()
        );
    }
}
