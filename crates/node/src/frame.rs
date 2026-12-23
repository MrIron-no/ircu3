//! Mesh wire format: a version preamble, then frames of the negotiated protocol version.
//!
//! **Preamble.** Both ends of every mesh link (the dialer and the acceptor) first send a [`Preamble`]: the range of
//! protocol versions this build speaks. Its layout never changes, so any two builds can read each other's. Each side
//! then picks the highest version both speak, `min(max_a, max_b)`, and refuses the link when that is below
//! `max(min_a, min_b)` (no common version). A build that introduces a protocol also speaks the one before it, so a
//! network can be upgraded one server at a time: old and new builds link at the old version, upgraded ones at the new.
//!
//! ```text
//! u32 BE  length of what follows, 11 + n (at most MAX_PREAMBLE_LEN)
//! u8      0     the version byte of a frame; 0 is never a protocol version
//! u8      0     the kind byte; 0 is never a frame kind
//! [u8; 4] "MESH"
//! u16 BE  min_protocol
//! u16 BE  max_protocol
//! u8      n, then n bytes of UTF-8: the sender's build, for diagnostics only
//! ```
//! A receiver ignores any bytes after the build string, so a later build may append fields without changing what an
//! earlier one reads.
//!
//! **Frames.** After the preamble every frame is: u32 BE length of what follows, the version byte, the kind byte and
//! the body. How the body of each kind is encoded is decided per version ([`Frame::encode_as`], [`FrameDecoder`]), so
//! a build that adds a protocol keeps the encodings of the one before. Bodies are postcard.
//!
//! **Protocol 1** has frame kinds 1 to 13: kind 12 is [`Frame::Echo`] (a hub's immediate answer to a beacon of the
//! member at the other end of the link, for the Hydra lease, `lease.rs`), and a digest's [`Topology`] carries the
//! reporting server's link reports. Kind 13 is [`Frame::Protocol`], the in-band renegotiation below.
//!
//! **Protocol 2** has the same frame kinds and bodies but one: a digest's [`Topology`] ends with the reporting
//! server's version string ([`Topology::version`]: an `Option`, then a string of at most [`ServerVersion::MAX_LEN`]
//! bytes of printable ASCII). Protocol 1 leaves it out, so a server learns another's version only over paths of
//! protocol 2 links; a link that moves to 2 carries each topology again (`node/renegotiation.rs`).
//!
//! **Protocol 3** has protocol 2's frame kinds and bodies, and adds kind 14, [`Frame::MsgPositions`]: sent once on
//! a link when the peer's Hello arrived (and after an in-band switch up to 3), it tells the peer, per origin, the
//! `msg_seq` below which the sender will never relay a client message on the link. A node that has never seen an
//! origin's messages uses it to start that origin's stream without waiting for messages that cannot come
//! (`msgbuf.rs`, "Peer positions").
//!
//! **Renegotiation.** A link keeps its version until both ends agree on a higher one, without dropping: after a hot
//! upgrade the end whose build now speaks a higher version than the link's offers its range
//! ([`ProtocolFrame::Offer`]); a peer that speaks a higher common version answers [`ProtocolFrame::Accept`] with it.
//! The accepting end encodes every frame after its accept at the new version; the offering end does so after it
//! read the accept. Since every frame names its version, the accepting end's decoder takes either version until the
//! first frame of the new one arrives ([`FrameDecoder::expect_switch`]), and the offering end's decoder moves at the
//! accept ([`FrameDecoder::set_version`]): no frame is read in the wrong layout. `node/renegotiation.rs` drives it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ircu3_core::encoding::{decode, encode};
use ircu3_core::event::{Event, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::merge::SideState;
use ircu3_core::state::State;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::io::{HoldCause, Message, RequestId};

/// The version byte of frames at [`ProtocolVersion::CURRENT`].
pub const PROTOCOL_VERSION: u8 = 3;
/// Maximum value of the length prefix (= 2 + body len).
pub const MAX_FRAME_LEN: u32 = 1 << 20;
/// Maximum value of a preamble's length prefix.
pub const MAX_PREAMBLE_LEN: u32 = 512;
/// The preamble's magic, after its zero version and kind bytes.
const PREAMBLE_MAGIC: [u8; 4] = *b"MESH";
/// Most bytes of a preamble's build string.
const MAX_BUILD_LEN: usize = 64;
/// Bytes of the u32 BE length prefix.
const LEN_PREFIX: usize = 4;
/// Highest frame kind of protocols 1 and 2 ([`Frame::Protocol`]).
const MAX_KIND_V1: u8 = 13;
/// Highest frame kind of protocol 3 ([`Frame::MsgPositions`]).
const MAX_KIND_V3: u8 = 14;
/// Length prefix + version + kind.
const HEADER_LEN: usize = LEN_PREFIX + 2;
/// Most `SnapshotChunk.data` bytes per chunk. The rest of a chunk frame (version, kind and the
/// varints of `request_id`, `index`, `total` and the data length) takes at most 25 bytes, so a
/// full chunk always fits in `MAX_FRAME_LEN`.
pub const SNAPSHOT_CHUNK_BYTES: usize = MAX_FRAME_LEN as usize - 64;

/// A mesh protocol version: what the frames of a link look like after the preamble. Only versions this build has a
/// codec for are ever negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// Protocol 1: the version preamble, then postcard frames of kinds 1..=13.
    pub const V1: ProtocolVersion = ProtocolVersion(1);
    /// Protocol 2: protocol 1 with each server's version string in its topology.
    pub const V2: ProtocolVersion = ProtocolVersion(2);
    /// Protocol 3: protocol 2 with frame kind 14, [`Frame::MsgPositions`].
    pub const V3: ProtocolVersion = ProtocolVersion(3);
    /// The newest protocol this build speaks.
    pub const CURRENT: ProtocolVersion = ProtocolVersion(PROTOCOL_VERSION as u16);
    /// A protocol after [`ProtocolVersion::CURRENT`] that exists only in tests (and with the `test-protocol` feature,
    /// for the simulator), with its own frame encoding (every body followed by [`TEST_NEXT_MARKER`]): two nodes given
    /// different ranges act as two builds, and a node given a wider range after a handover as an upgraded one.
    #[cfg(any(test, feature = "test-protocol"))]
    pub const TEST_NEXT: ProtocolVersion = ProtocolVersion(4);

    /// Whether frames of this version carry a server's version string in its topology (protocol 2 on).
    pub fn carries_versions(self) -> bool {
        self >= ProtocolVersion::V2
    }

    /// Whether links of this version carry [`Frame::MsgPositions`] (protocol 3 on).
    pub fn carries_msg_positions(self) -> bool {
        self >= ProtocolVersion::V3
    }

    /// Whether this build speaks the version (has its frame layout).
    pub fn is_spoken(self) -> bool {
        self.codec().is_some()
    }

    /// How frames of this version are laid out; `None` for a version this build does not speak.
    fn codec(self) -> Option<Codec> {
        match self {
            ProtocolVersion::V1 => Some(Codec::V1),
            ProtocolVersion::V2 => Some(Codec::V2),
            ProtocolVersion::V3 => Some(Codec::V3),
            #[cfg(any(test, feature = "test-protocol"))]
            ProtocolVersion::TEST_NEXT => Some(Codec::TestNext),
            _ => None,
        }
    }

    /// The version byte of this version's frames.
    fn byte(self) -> u8 {
        u8::try_from(self.0).expect("every protocol with a codec has a one-byte frame version")
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The trailing byte of every frame body of the test-only [`ProtocolVersion::TEST_NEXT`].
#[cfg(any(test, feature = "test-protocol"))]
pub const TEST_NEXT_MARKER: u8 = 0xa5;

/// The frame layouts of the protocol versions this build speaks. A new protocol adds a variant (and its version a
/// [`ProtocolVersion::codec`] arm); the previous one stays while the build still speaks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    V1,
    V2,
    V3,
    #[cfg(any(test, feature = "test-protocol"))]
    TestNext,
}

impl Codec {
    /// The highest frame kind this layout carries.
    fn max_kind(self) -> u8 {
        match self {
            Codec::V1 | Codec::V2 => MAX_KIND_V1,
            Codec::V3 => MAX_KIND_V3,
            #[cfg(any(test, feature = "test-protocol"))]
            Codec::TestNext => MAX_KIND_V3,
        }
    }
}

/// The protocol versions a build speaks, `min..=max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolRange {
    pub min: ProtocolVersion,
    pub max: ProtocolVersion,
}

impl ProtocolRange {
    /// What this build speaks: its own protocol and the ones before it (1 to 3), so it links with the builds before
    /// it during a rolling upgrade, those that speak protocol 1 only included.
    pub const BUILD: ProtocolRange = ProtocolRange {
        min: ProtocolVersion::V1,
        max: ProtocolVersion::CURRENT,
    };

    /// Whether `version` is in the range.
    pub fn contains(self, version: ProtocolVersion) -> bool {
        self.min <= version && version <= self.max
    }

    /// The version a link between a build speaking `self` and a peer speaking `peer` uses: the highest both speak,
    /// `min(max_a, max_b)`. Refused when that is below `max(min_a, min_b)`, or when the peer's range is malformed
    /// (`min` above `max`, or version 0).
    pub fn negotiate(self, peer: ProtocolRange) -> Result<ProtocolVersion, ProtocolMismatch> {
        let mismatch = || ProtocolMismatch {
            ours: self,
            theirs: peer,
        };
        if peer.min.0 == 0 || peer.min > peer.max {
            return Err(mismatch());
        }
        let version = self.max.min(peer.max);
        if version < self.min.max(peer.min) {
            return Err(mismatch());
        }
        Ok(version)
    }
}

impl fmt::Display for ProtocolRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min == self.max {
            write!(f, "{}", self.min)
        } else {
            write!(f, "{} to {}", self.min, self.max)
        }
    }
}

/// Two builds without a common protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no common mesh protocol: the peer speaks {theirs}, this server {ours}")]
pub struct ProtocolMismatch {
    pub ours: ProtocolRange,
    pub theirs: ProtocolRange,
}

/// The first thing each side of a mesh link sends (module docs): the protocol versions it speaks and its build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preamble {
    pub protocols: ProtocolRange,
    /// The sender's build (at most 64 bytes), for diagnostics only.
    pub build: String,
}

impl Preamble {
    /// This build's preamble for `protocols` (normally [`ProtocolRange::BUILD`]).
    pub fn ours(protocols: ProtocolRange) -> Preamble {
        Preamble {
            protocols,
            build: concat!("ircu3 ", env!("CARGO_PKG_VERSION")).into(),
        }
    }

    /// The preamble's bytes (module docs); a build string over 64 bytes is cut at a character boundary.
    pub fn encode(&self) -> Vec<u8> {
        let mut end = self.build.len().min(MAX_BUILD_LEN);
        while !self.build.is_char_boundary(end) {
            end -= 1;
        }
        let build = &self.build.as_bytes()[..end];
        let len = u32::try_from(2 + PREAMBLE_MAGIC.len() + 4 + 1 + build.len())
            .expect("a preamble is short");
        let mut out = Vec::with_capacity(LEN_PREFIX + len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&PREAMBLE_MAGIC);
        out.extend_from_slice(&self.protocols.min.0.to_be_bytes());
        out.extend_from_slice(&self.protocols.max.0.to_be_bytes());
        out.push(u8::try_from(build.len()).expect("at most 64 bytes"));
        out.extend_from_slice(build);
        out
    }

    /// The preamble that `bytes` hold, whole (as a node sends it in one `Output::Send`); `None` for anything else,
    /// a frame of any protocol included.
    pub fn parse(bytes: &[u8]) -> Option<Preamble> {
        let mut d = FrameDecoder::awaiting_preamble();
        d.push(bytes);
        match d.next_preamble() {
            Ok(Some(p)) if d.buf.is_empty() => Some(p),
            _ => None,
        }
    }

    /// A preamble from what follows its version and kind bytes; bytes after the build string are ignored.
    fn decode(body: &[u8]) -> Result<Preamble, FrameError> {
        let bad = |why: &str| FrameError::BadPreamble(why.into());
        let rest = body
            .strip_prefix(&PREAMBLE_MAGIC)
            .ok_or_else(|| bad("bad magic"))?;
        let (&[min_hi, min_lo, max_hi, max_lo, build_len], rest) = rest
            .split_first_chunk::<5>()
            .ok_or_else(|| bad("too short"))?;
        let build = rest
            .get(..usize::from(build_len))
            .ok_or_else(|| bad("too short"))?;
        let build = std::str::from_utf8(build).map_err(|_| bad("build is not UTF-8"))?;
        Ok(Preamble {
            protocols: ProtocolRange {
                min: ProtocolVersion(u16::from_be_bytes([min_hi, min_lo])),
                max: ProtocolVersion(u16::from_be_bytes([max_hi, max_lo])),
            },
            build: build.into(),
        })
    }
}

/// A mesh frame; the kind byte is given per variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// `Event` carries a full payload; the network config's operator classes made it large. Not boxed to keep the variant
// shape stable for callers (as `io::Output`).
#[allow(clippy::large_enum_variant)]
pub enum Frame {
    /// Kind 1.
    Hello(Hello),
    /// Kind 2.
    Event(Event),
    /// Kind 3.
    Ack(Ack),
    /// Kind 4: beacons and mesh reports of any number of origins.
    Digest(Digest),
    /// Kind 5.
    ReplayRequest(ReplayRequest),
    /// Kind 6.
    SnapshotRequest(SnapshotRequest),
    /// Kind 7.
    Snapshot(SnapshotChunk),
    /// Kind 8.
    Bye(Bye),
    /// Kind 9: a flooded client message, never stored in the log.
    Message(Message),
    /// Kind 10: an opaque remote query, flooded towards its target.
    Query(QueryFrame),
    /// Kind 11: the answer to a query, flooded back to the querier. Sent like kind 10.
    QueryReply(QueryReplyFrame),
    /// Kind 12: a hub's echo of a beacon of the server at the other end of the link, sent as soon as the hub accepts
    /// it. Never relayed.
    Echo(EchoFrame),
    /// Kind 13: in-band renegotiation of the link's protocol version (module docs). Never relayed.
    Protocol(ProtocolFrame),
    /// Kind 14, protocol 3 on: the sender's message stream positions (module docs). Never relayed.
    MsgPositions(MsgPositions),
}

impl Frame {
    pub fn kind(&self) -> u8 {
        match self {
            Frame::Hello(_) => 1,
            Frame::Event(_) => 2,
            Frame::Ack(_) => 3,
            Frame::Digest(_) => 4,
            Frame::ReplayRequest(_) => 5,
            Frame::SnapshotRequest(_) => 6,
            Frame::Snapshot(_) => 7,
            Frame::Bye(_) => 8,
            Frame::Message(_) => 9,
            Frame::Query(_) => 10,
            Frame::QueryReply(_) => 11,
            Frame::Echo(_) => 12,
            Frame::Protocol(_) => 13,
            Frame::MsgPositions(_) => 14,
        }
    }

    /// The frame at [`ProtocolVersion::CURRENT`] (see [`Frame::encode_as`]).
    pub fn encode(&self) -> Vec<u8> {
        self.encode_as(ProtocolVersion::CURRENT)
    }

    /// u32 BE length of (version + kind + body) | version | kind | body, the body as `version` encodes this kind.
    /// The body is the postcard of the inner struct only, not the Frame enum.
    ///
    /// # Panics
    /// If this build does not speak `version`, or `version` has no such kind: frames are only encoded at a version
    /// negotiated with the peer, and only the kinds it carries.
    pub fn encode_as(&self, version: ProtocolVersion) -> Vec<u8> {
        let codec = version
            .codec()
            .unwrap_or_else(|| panic!("protocol {version} is not spoken by this build"));
        assert!(
            self.kind() <= codec.max_kind(),
            "protocol {version} has no frame kind {}",
            self.kind()
        );
        let body = match codec {
            Codec::V1 | Codec::V2 | Codec::V3 => self.postcard_body(codec),
            #[cfg(any(test, feature = "test-protocol"))]
            Codec::TestNext => {
                let mut body = self.postcard_body(Codec::V3);
                body.push(TEST_NEXT_MARKER);
                body
            }
        };
        let len = u32::try_from(body.len() + 2).expect("frame body length fits in u32");
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.push(version.byte());
        out.push(self.kind());
        out.extend_from_slice(&body);
        out
    }

    /// The postcard body of this frame as `codec` (protocol 1, 2 or 3) lays it out.
    fn postcard_body(&self, codec: Codec) -> Vec<u8> {
        match self {
            Frame::Hello(b) => encode(b),
            Frame::Event(b) => encode(b),
            Frame::Ack(b) => encode(b),
            Frame::Digest(b) => wire::encode_digest(b, codec),
            Frame::ReplayRequest(b) => encode(b),
            Frame::SnapshotRequest(b) => encode(b),
            Frame::Snapshot(b) => encode(b),
            Frame::Bye(b) => encode(b),
            Frame::Message(b) => encode(b),
            Frame::Query(b) => encode(b),
            Frame::QueryReply(b) => encode(b),
            Frame::Echo(b) => encode(b),
            Frame::Protocol(b) => encode(b),
            Frame::MsgPositions(b) => encode(b),
        }
    }

    /// Decodes a body of the given kind as `codec` lays it out. The kind must be one of the codec's.
    fn decode_body(codec: Codec, kind: u8, body: &[u8]) -> Result<Frame, FrameError> {
        match codec {
            Codec::V1 | Codec::V2 | Codec::V3 => Frame::decode_postcard(codec, kind, body),
            #[cfg(any(test, feature = "test-protocol"))]
            Codec::TestNext => match body.split_last() {
                Some((&TEST_NEXT_MARKER, body)) => Frame::decode_postcard(Codec::V3, kind, body),
                _ => Err(FrameError::Decode("missing test protocol marker".into())),
            },
        }
    }

    /// A postcard body of protocol 1, 2 or 3 (`codec`); the kind is one of the codec's.
    fn decode_postcard(codec: Codec, kind: u8, body: &[u8]) -> Result<Frame, FrameError> {
        fn body_of<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
            decode(body).map_err(|e| FrameError::Decode(e.0))
        }
        Ok(match kind {
            1 => Frame::Hello(body_of(body)?),
            2 => Frame::Event(body_of(body)?),
            3 => Frame::Ack(body_of(body)?),
            4 => Frame::Digest(wire::decode_digest(body, codec)?),
            5 => Frame::ReplayRequest(body_of(body)?),
            6 => Frame::SnapshotRequest(body_of(body)?),
            7 => Frame::Snapshot(body_of(body)?),
            8 => Frame::Bye(body_of(body)?),
            9 => Frame::Message(body_of(body)?),
            10 => Frame::Query(body_of(body)?),
            11 => Frame::QueryReply(body_of(body)?),
            12 => Frame::Echo(body_of(body)?),
            13 => Frame::Protocol(body_of(body)?),
            14 if codec.max_kind() >= 14 => Frame::MsgPositions(body_of(body)?),
            other => return Err(FrameError::UnknownKind(other)),
        })
    }
}

/// Frame kind 13: in-band renegotiation of a link's protocol version (module docs, `node/renegotiation.rs`). Sent
/// only on an established link, encoded at the version the sender encodes the link's frames at then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolFrame {
    /// The protocol versions the sender's build speaks now. A peer that speaks a common version above the link's
    /// answers [`ProtocolFrame::Accept`] with the highest one. A peer that cannot answers with an offer of its own
    /// range if the sender speaks a version above the peer's highest, so the sender learns that it need not offer
    /// again; otherwise it ignores the offer.
    Offer(ProtocolRange),
    /// The link moves to this version: every later frame of the sender is encoded at it. Answers an offer.
    Accept(ProtocolVersion),
}

/// One origin's entry of [`MsgPositions`]: the sender relays no client message of `origin` below `next` on the
/// link any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsgPosition {
    pub origin: OriginId,
    /// At least 1.
    pub next: u64,
}

/// Frame kind 14 (protocol 3 on): per origin, the `msg_seq` below which the sender will never relay a client
/// message (frame kind 9) on this link: for an origin whose messages it buffers, its `next` (or the `floor` of a
/// forgotten stream, `msgbuf.rs`); for its own server, its next own `msg_seq`. Everything below was relayed already
/// (before this frame) or never will be. Sent once on a link, when the peer's Hello arrived (from then on the link
/// relays every message the sender takes as new, so the positions are exact), and again after an in-band switch to a
/// version that carries it; never relayed. Not in the Hello: that goes out before the link relays anything, and a
/// message taken as new in between would be below the Hello's positions without ever coming over the link.
///
/// At most one entry per server (the newest incarnation the sender has a stream of), in ascending server order, at
/// most [`MsgPositions::MAX`] of them, each `next` at least 1: checked on decode (a frame with anything else does not
/// decode). On the wire, postcard: the entry count, then per entry the server, the incarnation and `next`, each a
/// varint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MsgPositions(Vec<MsgPosition>);

impl MsgPositions {
    /// Most entries: more servers than any mesh has. A sender with more keeps the lowest server ids; an origin
    /// missing from the frame only means that the receiver waits for it as it would without the frame.
    pub const MAX: usize = 1024;

    /// The positions of `entries`: per server the newest incarnation's (and of one incarnation the lowest
    /// position), entries with `next` 0 left out, cut at [`MsgPositions::MAX`] servers.
    pub fn new(entries: impl IntoIterator<Item = MsgPosition>) -> MsgPositions {
        let mut by_server: BTreeMap<ServerId, MsgPosition> = BTreeMap::new();
        for e in entries.into_iter().filter(|e| e.next > 0) {
            let slot = by_server.entry(e.origin.server).or_insert(e);
            if e.origin.incarnation > slot.origin.incarnation
                || (e.origin == slot.origin && e.next < slot.next)
            {
                *slot = e;
            }
        }
        MsgPositions(by_server.into_values().take(MsgPositions::MAX).collect())
    }

    /// The position of `origin`, if the sender gave one (of that very incarnation).
    pub fn get(&self, origin: OriginId) -> Option<u64> {
        let i = self
            .0
            .binary_search_by_key(&origin.server, |e| e.origin.server)
            .ok()?;
        let e = self.0[i];
        (e.origin == origin).then_some(e.next)
    }

    /// The entries, in ascending server order.
    pub fn entries(&self) -> &[MsgPosition] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for MsgPositions {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<MsgPositions, D::Error> {
        use serde::de::Error;
        let entries = Vec::<MsgPosition>::deserialize(d)?;
        if entries.len() > MsgPositions::MAX {
            return Err(D::Error::custom("too many message positions"));
        }
        if entries.iter().any(|e| e.next == 0) {
            return Err(D::Error::custom("message position 0"));
        }
        if entries
            .windows(2)
            .any(|w| w[0].origin.server >= w[1].origin.server)
        {
            return Err(D::Error::custom(
                "message positions not one per server in ascending order",
            ));
        }
        Ok(MsgPositions(entries))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub server: ServerId,
    pub incarnation: Incarnation,
    pub max_rules_version: u16,
    pub active_rules_version: u16,
    /// Contiguous held per origin (`Log::held_seq_vector`).
    pub seq_vector: BTreeMap<OriginId, u64>,
    /// phase == Ready.
    pub ready: bool,
    /// `Log::pruned()`.
    pub pruned: BTreeMap<OriginId, u64>,
    /// Sender's reachable hub count.
    pub votes: u16,
    /// Sender's min reachable hub (`u32::MAX` if none).
    pub lowest_hub: ServerId,
    /// The sender's branch (`Log::branch_id`); `None` while it never partitioned.
    pub branch: Option<BranchId>,
    /// The servers of the sender's branch (`Log::branch_side`); `None` while it never partitioned.
    pub side: Option<BTreeSet<ServerId>>,
}

/// A branch, named by the id `(origin, seq)` of its last effective `Partition` or `Merge`.
pub type BranchId = (OriginId, u64);

/// Frame kind 12: hub `origin`, on `branch`, accepted beacon `of` of the server at the other end of the
/// link. The receiver counts it like a beacon of `origin` whose `view` echoes `of` (the Hydra lease, `lease.rs`), but
/// at once instead of at the hub's next tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoFrame {
    /// The hub's current origin.
    pub origin: OriginId,
    /// The hub's branch (`Log::branch_id`) when it accepted the beacon.
    pub branch: Option<BranchId>,
    /// The receiver's own beacon number echoed.
    pub of: u64,
}

/// split-semantics.md §4 Node: a branch's side state on offer for a `Merge`, as the `SideRef` the
/// merging leader puts in it. The blob itself is fetched by `SideRef::hash` (`SnapshotRequest::blob`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideOffer {
    /// The branch the side state belongs to.
    pub branch: BranchId,
    pub side_ref: SideRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub origin: OriginId,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon {
    pub origin: OriginId,
    pub beacon_no: u64,
    pub last_seq: u64,
    pub hlc: Stamp,
    pub frontier: Stamp,
    pub max_rules_version: u16,
    /// Highest beacon_no seen from each member's current origin (self included): the echo the Hydra lease reads
    /// (hydra.md "Owner-uplink domain"). Only voting members (hubs) fill it, leaves send it empty, so a link
    /// carries O(hubs × N) echo entries per interval.
    pub view: BTreeMap<ServerId, u64>,
    /// The origin's branch (`Log::branch_id`); `None` while it never partitioned.
    pub branch: Option<BranchId>,
    /// The origin's side state on offer for a Merge of its branch, while it has one.
    pub offer: Option<SideOffer>,
    /// The side states on offer for a heal (its own or another server's) that the origin holds, by hash
    ///: the heal leader merges only once every server of the heal holds
    /// every side state the Merge names.
    pub held: Vec<[u8; 32]>,
}

/// Frame kind 4 (split-semantics.md Addendum B): per link, the sender's own latest beacon on every tick, and the
/// beacons it learned that the link has not carried yet, each with its origin's mesh report. A beacon is relayed
/// once per link (as soon as it is learned), never flooded per origin, so a link carries O(N) entries per interval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Digest {
    pub entries: Vec<DigestEntry>,
}

/// One origin's latest beacon, and its mesh report from the same tick (`None`: none known).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestEntry {
    pub beacon: Beacon,
    pub report: Option<MeshReport>,
}

impl From<Beacon> for Digest {
    /// A digest of one beacon without a report.
    fn from(beacon: Beacon) -> Digest {
        Digest {
            entries: vec![DigestEntry {
                beacon,
                report: None,
            }],
        }
    }
}

/// What a server says about itself with each beacon, relayed with it: its beacon interval, a digest of
/// its state, and (only to a link that may not have it yet) its links and whom it hears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshReport {
    /// The origin's next beacon follows within this many ms (idle back-off): receivers scale its reachability
    /// timeout by `interval_ms / heartbeat_interval_ms`.
    pub interval_ms: u64,
    pub state: StateDigest,
    /// The origin's beacon number when `topology` last changed.
    pub topology_rev: u64,
    /// Sent only on a link that has not carried revision `topology_rev`.
    pub topology: Option<Topology>,
}

/// Enough of a server's state to tell whether two servers agree: the first 8 bytes of its state hash, the sum of its
/// applied seq vector (`Log::applied_seq_vector`) and its active rules version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDigest {
    pub hash: [u8; 8],
    pub applied: u64,
    pub rules_version: u16,
}

/// A server's direct links, the servers it hears (its reachable set, itself left out), its account of each of its
/// link neighbours, and its version.
///
/// A digest lays it out per protocol version (`wire`): protocol 1 carries every field but `version`. The derived
/// serde layout, with named fields, is the handover's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topology {
    pub links: Vec<PeerLink>,
    pub hears: Vec<ServerId>,
    /// One report per link neighbour of the server (configured, or linked), by ascending peer id. A server always
    /// sends them; `None` (the wire's option tag 0) is a topology without, which this build never sends.
    #[serde(default)]
    pub reports: Option<Vec<LinkReport>>,
    /// The server's version string, the one its IRC `351` reply shows (e.g. `ircu3-v0.1.0`); protocol 2 on. `None`:
    /// the server reports none, or the topology came over a protocol 1 link.
    #[serde(default)]
    pub version: Option<ServerVersion>,
}

/// A server's version string as a topology carries it: 1 to [`ServerVersion::MAX_LEN`] bytes of printable ASCII
/// without spaces (one token of the IRC `351` reply). Decoding one that is not fails.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ServerVersion(String);

impl ServerVersion {
    /// Most bytes of a version string.
    pub const MAX_LEN: usize = 64;

    /// `version` if it is a valid version string.
    pub fn new(version: impl Into<String>) -> Option<ServerVersion> {
        let v = version.into();
        let valid = !v.is_empty()
            && v.len() <= ServerVersion::MAX_LEN
            && v.bytes().all(|b| b.is_ascii_graphic());
        valid.then_some(ServerVersion(v))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServerVersion {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<ServerVersion, D::Error> {
        let v = String::deserialize(d)?;
        ServerVersion::new(v).ok_or_else(|| {
            serde::de::Error::custom(format_args!(
                "a version string is 1 to {} bytes of printable ASCII without spaces",
                ServerVersion::MAX_LEN
            ))
        })
    }
}

/// The digest's layouts per protocol: the same fields in the same order (postcard), the topology without its
/// `version` in protocol 1 and with it, last, in protocol 2.
mod wire {
    use ircu3_core::encoding::{decode, encode};
    use ircu3_core::ids::ServerId;
    use serde::{Deserialize, Serialize};

    use super::{
        Beacon, Codec, Digest, DigestEntry, FrameError, LinkReport, MeshReport, PeerLink,
        ServerVersion, StateDigest, Topology,
    };

    #[derive(Serialize, Deserialize)]
    struct WireDigest<E> {
        entries: Vec<E>,
    }

    #[derive(Serialize)]
    struct EntryOut<'a, T> {
        beacon: &'a Beacon,
        report: Option<ReportOf<T>>,
    }

    #[derive(Deserialize)]
    struct EntryIn<T> {
        beacon: Beacon,
        report: Option<ReportOf<T>>,
    }

    #[derive(Serialize, Deserialize)]
    struct ReportOf<T> {
        interval_ms: u64,
        state: StateDigest,
        topology_rev: u64,
        topology: Option<T>,
    }

    #[derive(Serialize)]
    struct TopologyV1Out<'a> {
        links: &'a [PeerLink],
        hears: &'a [ServerId],
        reports: &'a Option<Vec<LinkReport>>,
    }

    #[derive(Serialize)]
    struct TopologyV2Out<'a> {
        links: &'a [PeerLink],
        hears: &'a [ServerId],
        reports: &'a Option<Vec<LinkReport>>,
        version: &'a Option<ServerVersion>,
    }

    #[derive(Deserialize)]
    struct TopologyV1In {
        links: Vec<PeerLink>,
        hears: Vec<ServerId>,
        reports: Option<Vec<LinkReport>>,
    }

    #[derive(Deserialize)]
    struct TopologyV2In {
        links: Vec<PeerLink>,
        hears: Vec<ServerId>,
        reports: Option<Vec<LinkReport>>,
        version: Option<ServerVersion>,
    }

    fn out<'a, T>(
        d: &'a Digest,
        topology: impl Fn(&'a Topology) -> T,
    ) -> WireDigest<EntryOut<'a, T>> {
        WireDigest {
            entries: d
                .entries
                .iter()
                .map(|e| EntryOut {
                    beacon: &e.beacon,
                    report: e.report.as_ref().map(|r| ReportOf {
                        interval_ms: r.interval_ms,
                        state: r.state,
                        topology_rev: r.topology_rev,
                        topology: r.topology.as_ref().map(&topology),
                    }),
                })
                .collect(),
        }
    }

    fn into_digest<T>(d: WireDigest<EntryIn<T>>, topology: impl Fn(T) -> Topology) -> Digest {
        Digest {
            entries: d
                .entries
                .into_iter()
                .map(|e| DigestEntry {
                    beacon: e.beacon,
                    report: e.report.map(|r| MeshReport {
                        interval_ms: r.interval_ms,
                        state: r.state,
                        topology_rev: r.topology_rev,
                        topology: r.topology.map(&topology),
                    }),
                })
                .collect(),
        }
    }

    /// The body of a digest frame of protocol 1, 2 or 3 (`codec`; 3 lays it out as 2).
    pub(super) fn encode_digest(d: &Digest, codec: Codec) -> Vec<u8> {
        match codec {
            Codec::V1 => encode(&out(d, |t| TopologyV1Out {
                links: &t.links,
                hears: &t.hears,
                reports: &t.reports,
            })),
            _ => encode(&out(d, |t| TopologyV2Out {
                links: &t.links,
                hears: &t.hears,
                reports: &t.reports,
                version: &t.version,
            })),
        }
    }

    /// A digest frame's body of protocol 1, 2 or 3 (`codec`; 3 lays it out as 2).
    pub(super) fn decode_digest(body: &[u8], codec: Codec) -> Result<Digest, FrameError> {
        let err = |e: ircu3_core::encoding::DecodeError| FrameError::Decode(e.0);
        Ok(match codec {
            Codec::V1 => into_digest(
                decode::<WireDigest<EntryIn<TopologyV1In>>>(body).map_err(err)?,
                |t| Topology {
                    links: t.links,
                    hears: t.hears,
                    reports: t.reports,
                    version: None,
                },
            ),
            _ => into_digest(
                decode::<WireDigest<EntryIn<TopologyV2In>>>(body).map_err(err)?,
                |t| Topology {
                    links: t.links,
                    hears: t.hears,
                    reports: t.reports,
                    version: t.version,
                },
            ),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLink {
    pub peer: ServerId,
    /// The peer's Hello arrived (else the TLS link is up, the handshake is not done).
    pub established: bool,
}

/// Most bytes of [`DialReport::error`]: a server cuts a longer error at a character boundary before it reports it,
/// and a received topology with a longer one is ignored.
pub const MAX_DIAL_ERROR_BYTES: usize = 96;

/// What a server says about one of its link neighbours in its [`Topology`]. Times are wall times in ms
/// since the epoch on the reporting server's clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub peer: ServerId,
    /// Since when the link is in the state the topology's `links` give it: when it was established (or, during the
    /// handshake, when its TLS link came up); for a neighbour without a link, when the last established link to it
    /// ended. 0: not linked since the reporting server started.
    pub since_ms: u64,
    /// The link is held down (no link to the peer is accepted) until then.
    pub hold: Option<HoldReport>,
    /// The server dials the peer and its dials are failing.
    pub dial: Option<DialReport>,
}

/// A hold-down of a link: why, and until when (wall ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldReport {
    pub cause: HoldCause,
    pub until_ms: u64,
}

/// The failing dials of a link neighbour, since its last successful dial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialReport {
    /// The step the latest attempt failed at.
    pub step: DialStep,
    /// Why it failed (at most [`MAX_DIAL_ERROR_BYTES`]), e.g. `Connection refused`.
    pub error: String,
    /// Attempts that failed in a row.
    pub failures: u32,
    /// Wall time (ms) of the first failure of the run.
    pub failing_since_ms: u64,
}

/// The step of a dial: the TCP connect, the TLS handshake, or checking that the certificate names the member dialled.
/// Encoded as the variant's index in link reports: a new step needs a new protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DialStep {
    Connect,
    Handshake,
    Identify,
}

impl DialStep {
    /// The step's name, as in dial errors (`connect: Connection refused`).
    pub fn as_str(self) -> &'static str {
        match self {
            DialStep::Connect => "connect",
            DialStep::Handshake => "handshake",
            DialStep::Identify => "identify",
        }
    }
}

impl fmt::Display for DialStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `error` cut to at most [`MAX_DIAL_ERROR_BYTES`] at a character boundary.
pub fn bounded_dial_error(error: &str) -> String {
    let mut end = error.len().min(MAX_DIAL_ERROR_BYTES);
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    error[..end].to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub origin: OriginId,
    pub from_seq: u64,
    pub to_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRequest {
    pub request_id: u64,
    /// `Some(hash)` asks for the side state (`merge::SideState`) with that hash instead of a snapshot.
    pub blob: Option<[u8; 32]>,
}

/// `data` chunks concatenate to `encode(&SnapshotData)`, or for a blob request to `encode(&SideState)`. A blob
/// request the peer cannot serve is answered with one chunk of `total` 0 and no data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunk {
    pub request_id: u64,
    pub index: u32,
    pub total: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotData {
    pub base: State,
    pub base_frontier: Stamp,
    pub base_seq_vector: BTreeMap<OriginId, u64>,
    /// `Log::base_fences()`: every fence folded into the base, ascending `(origin, seq)`.
    pub base_fences: Vec<Event>,
    /// `Log::snapshot_events()`.
    pub events: Vec<Event>,
    pub state_hash_at_end: [u8; 32],
    /// The side states of the Merges the log holds (`Log::blobs`), so a Merge that is not folded yet
    /// applies on load ("Lost Merge input", split-semantics.md); each is checked against its `SideRef` hash.
    pub blobs: Vec<SideState>,
}

impl SnapshotData {
    /// The bytes a snapshot's chunks concatenate to, as protocol `version` lays them out (postcard in protocols 1
    /// to 3).
    /// A snapshot is encoded at the version the serving end encodes the link's frames at, and decoded at the version
    /// of its chunk frames.
    ///
    /// # Panics
    /// If this build does not speak `version` (see [`Frame::encode_as`]).
    pub fn encode_as(&self, version: ProtocolVersion) -> Vec<u8> {
        match version.codec() {
            Some(Codec::V1 | Codec::V2 | Codec::V3) => encode(self),
            #[cfg(any(test, feature = "test-protocol"))]
            Some(Codec::TestNext) => encode(self),
            None => panic!("protocol {version} is not spoken by this build"),
        }
    }

    /// The snapshot in `bytes`, received in chunk frames of protocol `version`.
    pub fn decode_as(bytes: &[u8], version: ProtocolVersion) -> Result<SnapshotData, FrameError> {
        match version.codec() {
            Some(Codec::V1 | Codec::V2 | Codec::V3) => {
                decode(bytes).map_err(|e| FrameError::Decode(e.0))
            }
            #[cfg(any(test, feature = "test-protocol"))]
            Some(Codec::TestNext) => decode(bytes).map_err(|e| FrameError::Decode(e.0)),
            None => Err(FrameError::Unsupported(version.0)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bye {
    pub reason: String,
}

/// Frame kind 10: query `id` of `origin` for server `to`. Every node that has not seen `(origin, id)` yet
/// hands it up if it is `to`, else forwards it with `ttl - 1` on its other links while that stays above 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryFrame {
    pub origin: OriginId,
    pub id: RequestId,
    pub to: ServerId,
    /// Hops left, starting at the member count.
    pub ttl: u16,
    /// At most `io::MAX_QUERY_PAYLOAD_BYTES`.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// Frame kind 11: server `origin`'s answer to query `id` of `to`, routed like a query (deduplicated by
/// `(origin, to, id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryReplyFrame {
    pub origin: OriginId,
    pub to: OriginId,
    pub id: RequestId,
    pub ttl: u16,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// Streaming decoder of one link's bytes that accepts arbitrary chunks: the peer's [`Preamble`] first
/// ([`FrameDecoder::awaiting_preamble`], [`FrameDecoder::next_preamble`]), then frames of the version negotiated from
/// it ([`FrameDecoder::set_version`], [`FrameDecoder::next_frame`]). During a renegotiation it also takes frames of
/// the version the link moves to ([`FrameDecoder::expect_switch`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameDecoder {
    #[serde(with = "serde_bytes")]
    buf: Vec<u8>,
    /// The protocol version of the link's frames; `None` until the peer's preamble was read and negotiated.
    #[serde(default)]
    version: Option<ProtocolVersion>,
    /// The version the peer moves to (this end accepted its offer): its frames come at `version` until the first
    /// one at this version, which replaces `version`.
    #[serde(default)]
    switching_to: Option<ProtocolVersion>,
}

impl FrameDecoder {
    /// A decoder of frames at [`ProtocolVersion::CURRENT`], with no preamble: for reading the frames a node sends on
    /// a link it already negotiated (tests and traces).
    pub fn new() -> FrameDecoder {
        FrameDecoder::at(ProtocolVersion::CURRENT)
    }

    /// A decoder of frames at `version`, with no preamble.
    pub fn at(version: ProtocolVersion) -> FrameDecoder {
        let mut d = FrameDecoder::default();
        d.set_version(version);
        d
    }

    /// The decoder of a new link: the peer's preamble comes first.
    pub fn awaiting_preamble() -> FrameDecoder {
        FrameDecoder::default()
    }

    /// The protocol version of the frames read last (the negotiated one until a renegotiation moves it); `None`
    /// while the preamble is awaited.
    pub fn version(&self) -> Option<ProtocolVersion> {
        self.version
    }

    /// The version the link moves to while a renegotiation this end accepted waits for the peer's first frame of it
    /// ([`FrameDecoder::expect_switch`]).
    pub fn switching_to(&self) -> Option<ProtocolVersion> {
        self.switching_to
    }

    /// From now on, frames must carry `version` (negotiated from the peer's preamble, or accepted by the peer in a
    /// renegotiation; one this build speaks). Ends a pending switch.
    pub fn set_version(&mut self, version: ProtocolVersion) {
        debug_assert!(version.codec().is_some(), "protocol {version} has no codec");
        self.version = Some(version);
        self.switching_to = None;
    }

    /// The peer moves to `version` at a frame boundary it chooses: frames of the current version are still read
    /// until the first one of `version`, after which only `version` is.
    pub fn expect_switch(&mut self, version: ProtocolVersion) {
        debug_assert!(version.codec().is_some(), "protocol {version} has no codec");
        if self.version == Some(version) {
            self.switching_to = None;
        } else {
            self.switching_to = Some(version);
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The peer's preamble; Ok(None) = needs more bytes. Refused (`BadPreamble`) as soon as the bytes show it is
    /// not one: a frame of some protocol in its place (a build from before the preamble), a length above
    /// `MAX_PREAMBLE_LEN`, a bad magic or a truncated build string. After an Err the decoder is poisoned.
    pub fn next_preamble(&mut self) -> Result<Option<Preamble>, FrameError> {
        let Some(&[l0, l1, l2, l3, version, kind]) = self.buf.first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        if version != 0 || kind != 0 {
            return Err(FrameError::BadPreamble(format!(
                "a protocol {version} frame came first (a build without version negotiation)"
            )));
        }
        let len = u32::from_be_bytes([l0, l1, l2, l3]);
        if len > MAX_PREAMBLE_LEN {
            return Err(FrameError::BadPreamble("too long".into()));
        }
        let total = LEN_PREFIX + len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let preamble = Preamble::decode(&self.buf[HEADER_LEN..total])?;
        self.buf.drain(..total);
        Ok(Some(preamble))
    }

    /// Ok(None) = needs more bytes. Check order: no version negotiated -> NotNegotiated; a version this build does
    /// not speak -> Unsupported; length > MAX -> FrameTooLarge (checked as soon as 4 bytes are present); length < 2
    /// -> Decode("frame too short"); version neither the link's nor the one it is switching to -> BadVersion; kind
    /// not one of the version's (1..=13 in protocols 1 and 2, 1..=14 in 3) -> UnknownKind; body decode failure -> Decode. After an Err
    /// the decoder is poisoned (keeps returning it).
    ///
    /// Poisoning needs no extra state: on error the offending bytes stay at the head of the buffer,
    /// so every later call re-detects the same error.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        let Some(expected) = self.version else {
            return Err(FrameError::NotNegotiated);
        };
        let Some(prefix) = self.buf.first_chunk::<LEN_PREFIX>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(*prefix);
        if len > MAX_FRAME_LEN {
            return Err(FrameError::FrameTooLarge(len));
        }
        if len < 2 {
            return Err(FrameError::Decode("frame too short".into()));
        }
        // Version and kind are checked as soon as their bytes arrive.
        // A link carried over from a build that spoke a version this one does not (a hot downgrade).
        let mut codec = expected
            .codec()
            .ok_or(FrameError::Unsupported(expected.0))?;
        let mut version = expected;
        if let Some(&byte) = self.buf.get(LEN_PREFIX) {
            match self.switching_to {
                _ if byte == expected.byte() => {}
                Some(next) if byte == next.byte() => {
                    codec = next.codec().ok_or(FrameError::Unsupported(next.0))?;
                    version = next;
                }
                _ => return Err(FrameError::BadVersion(byte)),
            }
        }
        if let Some(&kind) = self.buf.get(LEN_PREFIX + 1)
            && !(1..=codec.max_kind()).contains(&kind)
        {
            return Err(FrameError::UnknownKind(kind));
        }
        let total = LEN_PREFIX + len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let kind = self.buf[LEN_PREFIX + 1];
        let frame = Frame::decode_body(codec, kind, &self.buf[HEADER_LEN..total])?;
        self.buf.drain(..total);
        if version != expected {
            // The peer's first frame of the new version: it sends none of the old one any more.
            self.set_version(version);
        }
        Ok(Some(frame))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame too large")]
    FrameTooLarge(u32),
    #[error("bad protocol version {0}")]
    BadVersion(u8),
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    #[error("decode: {0}")]
    Decode(String),
    #[error("bad version preamble: {0}")]
    BadPreamble(String),
    /// A frame was read before a protocol version was negotiated (a bug of the caller).
    #[error("no protocol version negotiated")]
    NotNegotiated,
    /// The link's version is not spoken by this build: it was negotiated by an earlier build that handed the link over.
    #[error("protocol {0} is not spoken by this build")]
    Unsupported(u16),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{MsgKind, MsgTarget};
    use ircu3_core::event::Payload;
    use ircu3_core::ids::SessionId;
    use serde::de::DeserializeOwned;
    use std::fmt::Debug;

    fn origin(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn stamp(wall_ms: u64, counter: u32) -> Stamp {
        Stamp {
            wall_ms,
            counter,
            server: ServerId(1),
            incarnation: Incarnation(2),
        }
    }

    fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) {
        let bytes = encode(value);
        assert_eq!(decode::<T>(&bytes).as_ref(), Ok(value));
    }

    fn hello() -> Hello {
        let mut seq_vector = BTreeMap::new();
        seq_vector.insert(origin(1, 2), 10);
        seq_vector.insert(origin(3, 4), 7);
        let mut pruned = BTreeMap::new();
        pruned.insert(origin(3, 4), 5);
        Hello {
            server: ServerId(1),
            incarnation: Incarnation(2),
            max_rules_version: 2,
            active_rules_version: 1,
            seq_vector,
            ready: true,
            pruned,
            votes: 3,
            lowest_hub: ServerId(u32::MAX),
            branch: Some((origin(3, 4), 9)),
            side: Some(BTreeSet::from([ServerId(1), ServerId(3)])),
        }
    }

    fn beacon() -> Beacon {
        let mut view = BTreeMap::new();
        view.insert(ServerId(1), 4);
        view.insert(ServerId(2), 9);
        Beacon {
            origin: origin(1, 2),
            beacon_no: 4,
            last_seq: 10,
            hlc: stamp(1000, 1),
            frontier: stamp(990, 0),
            max_rules_version: 2,
            view,
            branch: None,
            offer: Some(SideOffer {
                branch: (origin(1, 2), 3),
                side_ref: SideRef {
                    side: BTreeSet::from([ServerId(1)]),
                    cut: BTreeMap::from([(origin(1, 2), 5)]),
                    max_stamp: stamp(990, 2),
                    hash: [9; 32],
                },
            }),
            held: vec![[9; 32]],
        }
    }

    fn event() -> Event {
        Event {
            origin: origin(1, 2),
            seq: 1,
            stamp: stamp(1000, 0),
            session: None,
            payload: Payload::Probe { value: 9 },
        }
    }

    #[test]
    fn hello_body_roundtrip() {
        roundtrip(&hello());
        let mut empty = hello();
        empty.seq_vector.clear();
        empty.pruned.clear();
        empty.ready = false;
        roundtrip(&empty);
    }

    #[test]
    fn event_body_roundtrip() {
        roundtrip(&event());
    }

    #[test]
    fn ack_body_roundtrip_and_bytes() {
        let ack = Ack {
            origin: origin(1, 2),
            seq: 3,
        };
        roundtrip(&ack);
        // Wire lock: (server varint, incarnation varint, seq varint).
        assert_eq!(encode(&ack), vec![1, 2, 3]);
    }

    fn digest() -> Digest {
        let mut d = Digest::from(beacon());
        d.entries.push(DigestEntry {
            beacon: Beacon {
                origin: origin(3, 4),
                view: BTreeMap::new(),
                offer: None,
                held: Vec::new(),
                ..beacon()
            },
            report: Some(MeshReport {
                interval_ms: 2_000,
                state: StateDigest {
                    hash: [1, 2, 3, 4, 5, 6, 7, 8],
                    applied: 42,
                    rules_version: 4,
                },
                topology_rev: 3,
                topology: Some(Topology {
                    links: vec![PeerLink {
                        peer: ServerId(1),
                        established: true,
                    }],
                    hears: vec![ServerId(1), ServerId(2)],
                    reports: None,
                    version: None,
                }),
            }),
        });
        d
    }

    /// Link reports: an established link, a neighbour held down by an operator, and one whose dials fail.
    fn reports() -> Vec<LinkReport> {
        vec![
            LinkReport {
                peer: ServerId(1),
                since_ms: 1_767_225_600_000,
                hold: None,
                dial: None,
            },
            LinkReport {
                peer: ServerId(2),
                since_ms: 1_767_225_000_000,
                hold: Some(HoldReport {
                    cause: HoldCause::Operator,
                    until_ms: 1_767_225_900_000,
                }),
                dial: None,
            },
            LinkReport {
                peer: ServerId(4),
                since_ms: 0,
                hold: None,
                dial: Some(DialReport {
                    step: DialStep::Connect,
                    error: "Connection refused".into(),
                    failures: 12,
                    failing_since_ms: 1_767_225_500_000,
                }),
            },
        ]
    }

    /// [`digest`] with the second entry's topology carrying link reports.
    fn digest_with_reports() -> Digest {
        let mut d = digest();
        let t = d.entries[1]
            .report
            .as_mut()
            .and_then(|r| r.topology.as_mut())
            .expect("a topology");
        t.reports = Some(reports());
        d
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Protocol 1 frames, one per kind of [`all_frames`]: a build that speaks protocol 1 must keep its encoding to the
    /// byte, or it no longer links with the builds before it.
    const PROTOCOL_1_FRAMES: [&str; 14] = [
        "000000200101010202010201020a030407010103040503ffffffff0f0103040901020103",
        "0000000d0102010201e807000102000009",
        "000000050103010201",
        "000000920104020102040ae807010102de070001020202010402090001010203010101010205de070201020909090909090909090909090909090909090909090909090909090909090909010909090909090909090909090909090909090909090909090909090909090909000304040ae807010102de07000102020000000001d00f01020304050607082a04030101010102010200",
        "00000006010501020102",
        "0000000401060300",
        "00000009010703000103010203",
        "0000000401080162",
        "0000002f0109010204e80701010207b4240005236368616e010568656c6c6f010c2b64726166742f7265706c7905312d322d33",
        "00000013010a01020703040b57484f495320616c696365",
        "0000000d010b03040102070404000102ff",
        "00000009010c03040101020911",
        "00000005010d000102",
        "00000004010d0102",
    ];

    #[test]
    fn protocol_1_encodings_are_frozen() {
        for (f, want) in all_frames().iter().zip(PROTOCOL_1_FRAMES) {
            let bytes = f.encode_as(ProtocolVersion::V1);
            assert_eq!(hex(&bytes), want, "{f:?}");
            let mut dec = FrameDecoder::at(ProtocolVersion::V1);
            dec.push(&bytes);
            assert_eq!(dec.next_frame().as_ref(), Ok(&Some(f.clone())));
        }
    }

    /// The digest's topology ends with its link reports: an `Option` (0 none, 1 some), then per report its peer,
    /// `since_ms`, hold (cause, `until_ms`) and dial (step, error, failures, `failing_since_ms`), each an `Option`.
    #[test]
    fn protocol_1_digest_bytes() {
        let without = Frame::Digest(digest()).encode_as(ProtocolVersion::V1);
        assert_eq!(without.last(), Some(&0), "no reports: the option's None");
        let bytes = Frame::Digest(digest_with_reports()).encode_as(ProtocolVersion::V1);
        let tail = "01\
            03\
            01 80d0eab6b733 00 00\
            02 c080c6b6b733 01 00 e0f7fcb6b733 00\
            04 00 00 01 00 12 436f6e6e656374696f6e2072656675736564 0c e0c2e4b6b733"
            .replace(' ', "");
        let body = without.len() - 1;
        assert_eq!(bytes[6..body], without[6..body]);
        assert_eq!(&hex(&bytes)[2 * body..], tail);
        let mut dec = FrameDecoder::at(ProtocolVersion::V1);
        dec.push(&bytes);
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::Digest(digest_with_reports())))
        );
    }

    /// [`digest_with_reports`] with the second entry's topology carrying a version.
    fn digest_with_version() -> Digest {
        let mut d = digest_with_reports();
        let t = d.entries[1]
            .report
            .as_mut()
            .and_then(|r| r.topology.as_mut())
            .expect("a topology");
        t.version = ServerVersion::new("ircu3-v0.1.0");
        d
    }

    /// Protocol 2 frames, one per kind of [`all_frames`] and a digest whose topology has a version: protocol 1's
    /// bodies, but a digest's topologies end with their version. A build that speaks protocol 2 must keep its encoding
    /// to the byte.
    const PROTOCOL_2_FRAMES: [&str; 15] = [
        "000000200201010202010201020a030407010103040503ffffffff0f0103040901020103",
        "0000000d0202010201e807000102000009",
        "000000050203010201",
        "000000930204020102040ae807010102de070001020202010402090001010203010101010205de070201020909090909090909090909090909090909090909090909090909090909090909010909090909090909090909090909090909090909090909090909090909090909000304040ae807010102de07000102020000000001d00f01020304050607082a0403010101010201020000",
        "00000006020501020102",
        "0000000402060300",
        "00000009020703000103010203",
        "0000000402080162",
        "0000002f0209010204e80701010207b4240005236368616e010568656c6c6f010c2b64726166742f7265706c7905312d322d33",
        "00000013020a01020703040b57484f495320616c696365",
        "0000000d020b03040102070404000102ff",
        "00000009020c03040101020911",
        "00000005020d000102",
        "00000004020d0102",
        "000000d90204020102040ae807010102de070001020202010402090001010203010101010205de070201020909090909090909090909090909090909090909090909090909090909090909010909090909090909090909090909090909090909090909090909090909090909000304040ae807010102de07000102020000000001d00f01020304050607082a04030101010102010201030180d0eab6b733000002c080c6b6b7330100e0f7fcb6b73300040000010012436f6e6e656374696f6e20726566757365640ce0c2e4b6b733010c69726375332d76302e312e30",
    ];

    #[test]
    fn protocol_2_encodings_are_frozen() {
        let mut frames = all_frames();
        frames.push(Frame::Digest(digest_with_version()));
        for (f, want) in frames.iter().zip(PROTOCOL_2_FRAMES) {
            let bytes = f.encode_as(ProtocolVersion::V2);
            assert_eq!(hex(&bytes), want, "{f:?}");
            let mut dec = FrameDecoder::at(ProtocolVersion::V2);
            dec.push(&bytes);
            assert_eq!(dec.next_frame().as_ref(), Ok(&Some(f.clone())));
        }
    }

    /// A protocol 2 topology ends with its version after the link reports: an `Option` (0 none, 1 some), then the
    /// string's length and bytes. Protocol 1 leaves it out; read there, the topology has none.
    #[test]
    fn protocol_2_digest_bytes() {
        let v1 = Frame::Digest(digest_with_version()).encode_as(ProtocolVersion::V1);
        assert_eq!(
            v1,
            Frame::Digest(digest_with_reports()).encode_as(ProtocolVersion::V1)
        );
        let v2 = Frame::Digest(digest_with_version()).encode_as(ProtocolVersion::V2);
        let tail = "01 0c 69726375332d76302e312e30".replace(' ', "");
        assert_eq!(v2[5..v1.len()], v1[5..]);
        assert_eq!(hex(&v2[v1.len()..]), tail);
        let without = Frame::Digest(digest_with_reports()).encode_as(ProtocolVersion::V2);
        assert_eq!(
            hex(&without[v1.len()..]),
            "00",
            "no version: the option's None"
        );
        let mut dec = FrameDecoder::at(ProtocolVersion::V1);
        dec.push(&v1);
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::Digest(digest_with_reports())))
        );
    }

    /// Message stream positions of three servers: small and large ids, incarnations and positions.
    fn positions() -> MsgPositions {
        MsgPositions::new([
            MsgPosition {
                origin: origin(300, 1_767_225_600_000),
                next: 70_000,
            },
            MsgPosition {
                origin: origin(1, 2),
                next: 5,
            },
            MsgPosition {
                origin: origin(3, 4),
                next: 1,
            },
        ])
    }

    /// Protocol 3 frames: protocol 2's, one per kind of [`all_frames`] and the digest whose topology has a version,
    /// with kind 14 after them, with positions and without. A build that speaks protocol 3 must keep its encoding to
    /// the byte.
    const PROTOCOL_3_FRAMES: [&str; 17] = [
        "000000200301010202010201020a030407010103040503ffffffff0f0103040901020103",
        "0000000d0302010201e807000102000009",
        "000000050303010201",
        "000000930304020102040ae807010102de070001020202010402090001010203010101010205de070201020909090909090909090909090909090909090909090909090909090909090909010909090909090909090909090909090909090909090909090909090909090909000304040ae807010102de07000102020000000001d00f01020304050607082a0403010101010201020000",
        "00000006030501020102",
        "0000000403060300",
        "00000009030703000103010203",
        "0000000403080162",
        "0000002f0309010204e80701010207b4240005236368616e010568656c6c6f010c2b64726166742f7265706c7905312d322d33",
        "00000013030a01020703040b57484f495320616c696365",
        "0000000d030b03040102070404000102ff",
        "00000009030c03040101020911",
        "00000005030d000102",
        "00000004030d0102",
        "000000d90304020102040ae807010102de070001020202010402090001010203010101010205de070201020909090909090909090909090909090909090909090909090909090909090909010909090909090909090909090909090909090909090909090909090909090909000304040ae807010102de07000102020000000001d00f01020304050607082a04030101010102010201030180d0eab6b733000002c080c6b6b7330100e0f7fcb6b73300040000010012436f6e6e656374696f6e20726566757365640ce0c2e4b6b733010c69726375332d76302e312e30",
        "00000014030e03010205030401ac0280d0eab6b733f0a204",
        "00000003030e00",
    ];

    #[test]
    fn protocol_3_encodings_are_frozen() {
        let mut frames = all_frames();
        frames.push(Frame::Digest(digest_with_version()));
        frames.push(Frame::MsgPositions(positions()));
        frames.push(Frame::MsgPositions(MsgPositions::default()));
        assert_eq!(frames.len(), PROTOCOL_3_FRAMES.len());
        for (f, want) in frames.iter().zip(PROTOCOL_3_FRAMES) {
            let bytes = f.encode_as(ProtocolVersion::V3);
            assert_eq!(hex(&bytes), want, "{f:?}");
            let mut dec = FrameDecoder::at(ProtocolVersion::V3);
            dec.push(&bytes);
            assert_eq!(dec.next_frame().as_ref(), Ok(&Some(f.clone())));
        }
        // Protocol 2's kinds keep protocol 2's bodies.
        for (v3, v2) in PROTOCOL_3_FRAMES.iter().zip(PROTOCOL_2_FRAMES) {
            assert_eq!(v3[..8], v2[..8]);
            assert_eq!(&v3[8..10], "03");
            assert_eq!(v3[10..], v2[10..]);
        }
    }

    /// The positions frame's body: the entry count, then per entry the server, the incarnation and the position,
    /// each a varint, in ascending server order.
    #[test]
    fn msg_positions_body_bytes() {
        let bytes = encode(&positions());
        let want = concat!("03", "010205", "030401", "ac02", "80d0eab6b733", "f0a204");
        assert_eq!(hex(&bytes), want);
        roundtrip(&positions());
        assert_eq!(encode(&MsgPositions::default()), vec![0]);
        // Three servers, about 4 bytes each with small numbers: a mesh of 50 servers with busy streams and
        // timestamp incarnations takes well under 1 KiB.
        let fifty = MsgPositions::new((1..=50).map(|s| MsgPosition {
            origin: origin(s, 1_767_225_600_000 + u64::from(s)),
            next: 1_000_000,
        }));
        assert_eq!(fifty.entries().len(), 50);
        assert!(Frame::MsgPositions(fifty).encode().len() <= 50 * 11 + 8);
    }

    /// The sender keeps one entry per server, the newest incarnation's, and at most `MAX`; a lookup matches the
    /// incarnation exactly.
    #[test]
    fn msg_positions_are_one_per_server_and_bounded() {
        let p = MsgPositions::new([
            MsgPosition {
                origin: origin(2, 7),
                next: 9,
            },
            MsgPosition {
                origin: origin(2, 8),
                next: 3,
            },
            MsgPosition {
                origin: origin(2, 6),
                next: 1,
            },
            MsgPosition {
                origin: origin(1, 1),
                next: 0,
            },
        ]);
        assert_eq!(
            p.entries(),
            [MsgPosition {
                origin: origin(2, 8),
                next: 3
            }]
        );
        assert_eq!(p.get(origin(2, 8)), Some(3));
        assert_eq!(p.get(origin(2, 7)), None);
        assert_eq!(p.get(origin(1, 1)), None);
        let many = MsgPositions::new((0..=MsgPositions::MAX as u32).rev().map(|s| MsgPosition {
            origin: origin(s, 1),
            next: 1,
        }));
        assert_eq!(many.entries().len(), MsgPositions::MAX);
        assert_eq!(many.entries()[0].origin.server, ServerId(0));
        let json = serde_json::to_value(positions()).expect("json");
        assert_eq!(
            serde_json::from_value::<MsgPositions>(json).expect("handover"),
            positions()
        );
    }

    /// A positions frame with two entries of one server, out of order, a position 0 or more than `MAX` entries does
    /// not decode.
    #[test]
    fn msg_positions_are_checked_on_decode() {
        let entry = |s: u32, i: u64, n: u64| MsgPosition {
            origin: origin(s, i),
            next: n,
        };
        let bad: [Vec<MsgPosition>; 4] = [
            vec![entry(2, 7, 1), entry(2, 8, 1)],
            vec![entry(3, 1, 1), entry(2, 1, 1)],
            vec![entry(2, 1, 0)],
            (1..=MsgPositions::MAX as u32 + 1)
                .map(|s| entry(s, 1, 1))
                .collect(),
        ];
        for entries in bad {
            let body = encode(&entries);
            let mut dec = FrameDecoder::at(ProtocolVersion::V3);
            dec.push(&raw(3, 14, &body));
            assert!(
                matches!(dec.next_frame(), Err(FrameError::Decode(_))),
                "{entries:?}"
            );
        }
        let most: Vec<MsgPosition> = (1..=MsgPositions::MAX as u32)
            .map(|s| entry(s, 1, 1))
            .collect();
        let mut dec = FrameDecoder::at(ProtocolVersion::V3);
        dec.push(&raw(3, 14, &encode(&most)));
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::MsgPositions(MsgPositions::new(most))))
        );
    }

    /// A version string is 1 to 64 bytes of printable ASCII without spaces, made so and checked on decode: a
    /// protocol 2 topology with any other string does not decode.
    #[test]
    fn a_topology_version_is_bounded_and_checked_on_decode() {
        let longest = "v".repeat(ServerVersion::MAX_LEN);
        assert_eq!(
            ServerVersion::new(longest.clone()).map(|v| v.to_string()),
            Some(longest.clone())
        );
        for bad in [
            "",
            "ircu3 v1",
            "ircu3-\u{e9}",
            "a\tb",
            "a\u{7f}",
            &format!("{longest}v"),
        ] {
            assert_eq!(ServerVersion::new(bad), None, "{bad:?}");
        }
        assert_eq!(
            serde_json::to_value(ServerVersion::new("ircu3-v0.1.0")).expect("json"),
            serde_json::json!("ircu3-v0.1.0")
        );
        assert!(serde_json::from_value::<ServerVersion>(serde_json::json!("a b")).is_err());
        // The good frame, then its version string changed to one with a space, and to 65 bytes.
        let good = Frame::Digest(digest_with_version()).encode_as(ProtocolVersion::V2);
        let at = good.len() - "ircu3-v0.1.0".len();
        let mut spaced = good[HEADER_LEN..].to_vec();
        spaced[at - HEADER_LEN + 5] = b' ';
        let mut long = good[HEADER_LEN..at - 1].to_vec();
        long.push(65);
        long.extend(std::iter::repeat_n(b'v', 65));
        for body in [spaced, long] {
            let mut dec = FrameDecoder::at(ProtocolVersion::V2);
            dec.push(&raw(2, 4, &body));
            assert!(
                matches!(dec.next_frame(), Err(FrameError::Decode(_))),
                "{body:?}"
            );
        }
        let mut dec = FrameDecoder::at(ProtocolVersion::V2);
        dec.push(&good);
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::Digest(digest_with_version())))
        );
    }

    /// The renegotiation frame's body: the variant index, then an offer's range (min, max) or the accepted version,
    /// each a varint.
    #[test]
    fn protocol_frame_body_bytes() {
        let offer = ProtocolFrame::Offer(range(1, 2));
        roundtrip(&offer);
        assert_eq!(encode(&offer), vec![0, 1, 2]);
        let accept = ProtocolFrame::Accept(ProtocolVersion(2));
        roundtrip(&accept);
        assert_eq!(encode(&accept), vec![1, 2]);
        assert_eq!(
            encode(&ProtocolFrame::Offer(range(300, 301))),
            vec![0, 0xac, 0x02, 0xad, 0x02]
        );
        assert_eq!(Frame::Protocol(offer).kind(), 13);
    }

    /// The beacon digest's size for a hub of a 7-member mesh with 6 link neighbours:
    /// the own entry every tick (no topology: the link carried its revision) and with its topology (sent once per
    /// change), all links up, then two of them down (one held down, one failing to dial).
    #[test]
    fn link_reports_keep_the_digest_small() {
        let now = 1_767_225_600_000u64;
        let peers: Vec<ServerId> = (2..=7).map(ServerId).collect();
        let up = |p: ServerId| LinkReport {
            peer: p,
            since_ms: now - 3_600_000,
            hold: None,
            dial: None,
        };
        let entry = |topology: Option<Topology>| DigestEntry {
            beacon: Beacon {
                origin: origin(1, now),
                beacon_no: 100_000,
                last_seq: 100_000,
                hlc: Stamp {
                    wall_ms: now,
                    counter: 3,
                    server: ServerId(1),
                    incarnation: Incarnation(now),
                },
                frontier: Stamp {
                    wall_ms: now - 1_000,
                    counter: 1,
                    server: ServerId(3),
                    incarnation: Incarnation(now),
                },
                max_rules_version: 1,
                view: peers.iter().map(|&p| (p, 100_000)).collect(),
                branch: None,
                offer: None,
                held: Vec::new(),
            },
            report: Some(MeshReport {
                interval_ms: 1_000,
                state: StateDigest {
                    hash: [0xff; 8],
                    applied: 1 << 30,
                    rules_version: 1,
                },
                topology_rev: 99_990,
                topology,
            }),
        };
        let size = |e: &DigestEntry| {
            Frame::Digest(Digest {
                entries: vec![e.clone()],
            })
            .encode()
            .len()
        };
        let links = |down: &[u32]| {
            peers
                .iter()
                .filter(|p| !down.contains(&p.0))
                .map(|&peer| PeerLink {
                    peer,
                    established: true,
                })
                .collect::<Vec<_>>()
        };
        let all_up = Topology {
            links: links(&[]),
            hears: peers.clone(),
            reports: Some(peers.iter().map(|&p| up(p)).collect()),
            version: None,
        };
        let mut degraded = Topology {
            links: links(&[6, 7]),
            hears: peers.clone(),
            reports: all_up.reports.clone(),
            version: None,
        };
        let r = degraded.reports.as_mut().expect("reports");
        r[4] = LinkReport {
            peer: ServerId(6),
            since_ms: now - 120_000,
            hold: Some(HoldReport {
                cause: HoldCause::Flapping,
                until_ms: now + 480_000,
            }),
            dial: None,
        };
        r[5] = LinkReport {
            peer: ServerId(7),
            since_ms: now - 600_000,
            hold: None,
            dial: Some(DialReport {
                step: DialStep::Handshake,
                error: bounded_dial_error(&"tls handshake eof: peer closed connection ".repeat(4)),
                failures: 312,
                failing_since_ms: now - 600_000,
            }),
        };
        let without_reports = Topology {
            reports: None,
            ..all_up.clone()
        };
        let versioned = |version: &str| Topology {
            version: ServerVersion::new(version),
            ..all_up.clone()
        };
        let sizes = [
            size(&entry(None)),
            size(&entry(Some(without_reports))),
            size(&entry(Some(all_up.clone()))),
            size(&entry(Some(degraded))),
            size(&entry(Some(versioned("ircu3-v0.1.0")))),
            size(&entry(Some(versioned("ircu3-5f40bb6942d2-dirty")))),
            size(&entry(Some(versioned(&"x".repeat(ServerVersion::MAX_LEN))))),
        ];
        // Every tick: no topology. Once per topology change: its links and servers, then for the reports 2 bytes and
        // 9 per neighbour (peer, since, two empty options), more for a hold (7) and a failing dial (the error, at most
        // 96 bytes, and 10 more), and (protocol 2) the version's option tag, then its length and bytes: at most 66.
        assert_eq!(sizes, [98, 120, 175, 284, 188, 200, 240]);
        // Protocol 1 leaves out the version's option tag.
        let v1 = |e: &DigestEntry| {
            Frame::Digest(Digest {
                entries: vec![e.clone()],
            })
            .encode_as(ProtocolVersion::V1)
            .len()
        };
        assert_eq!(v1(&entry(Some(all_up.clone()))), 174);
        assert_eq!(v1(&entry(Some(versioned("ircu3-v0.1.0")))), 174);
    }

    #[test]
    fn beacon_body_roundtrip() {
        roundtrip(&beacon());
    }

    #[test]
    fn digest_body_roundtrip() {
        roundtrip(&digest());
        roundtrip(&Digest::default());
    }

    /// Addendum B: an idle leaf's entry (no view, no offer, no topology change) stays small, so a digest of N origins
    /// is O(N) bytes.
    #[test]
    fn idle_digest_entry_is_small() {
        let entry = DigestEntry {
            beacon: Beacon {
                origin: origin(7, 1_767_225_600_000),
                beacon_no: 100_000,
                last_seq: 100_000,
                hlc: Stamp {
                    wall_ms: 1_767_225_600_000,
                    counter: 3,
                    server: ServerId(7),
                    incarnation: Incarnation(1_767_225_600_000),
                },
                frontier: Stamp {
                    wall_ms: 1_767_225_599_000,
                    counter: 1,
                    server: ServerId(3),
                    incarnation: Incarnation(1_767_225_600_000),
                },
                max_rules_version: 4,
                view: BTreeMap::new(),
                branch: Some((origin(1, 1_767_225_600_000), 99)),
                offer: None,
                held: Vec::new(),
            },
            report: Some(MeshReport {
                interval_ms: 2_000,
                state: StateDigest {
                    hash: [0xff; 8],
                    applied: 1 << 40,
                    rules_version: 4,
                },
                topology_rev: 100_000,
                topology: None,
            }),
        };
        let len = encode(&entry).len();
        assert!(len <= 96, "{len} bytes");
    }

    #[test]
    fn replay_request_body_roundtrip_and_bytes() {
        let r = ReplayRequest {
            origin: origin(1, 2),
            from_seq: 11,
            to_seq: 300,
        };
        roundtrip(&r);
        assert_eq!(encode(&r), vec![1, 2, 11, 0xac, 0x02]);
    }

    #[test]
    fn snapshot_request_body_roundtrip() {
        let r = SnapshotRequest {
            request_id: 1,
            blob: None,
        };
        roundtrip(&r);
        assert_eq!(encode(&r), vec![1, 0]);
        let r = SnapshotRequest {
            request_id: 2,
            blob: Some([7; 32]),
        };
        roundtrip(&r);
        assert_eq!(encode(&r).len(), 1 + 1 + 32);
    }

    #[test]
    fn snapshot_chunk_body_roundtrip() {
        roundtrip(&SnapshotChunk {
            request_id: 1,
            index: 0,
            total: 2,
            data: vec![0xde, 0xad, 0xbe, 0xef],
        });
        roundtrip(&SnapshotChunk {
            request_id: u64::MAX,
            index: u32::MAX - 1,
            total: u32::MAX,
            data: vec![],
        });
    }

    #[test]
    fn snapshot_data_roundtrip_through_concatenated_chunks() {
        let mut base_seq_vector = BTreeMap::new();
        base_seq_vector.insert(origin(1, 2), 4);
        let data = SnapshotData {
            base: State::new(),
            base_frontier: stamp(900, 0),
            base_seq_vector,
            base_fences: vec![Event {
                payload: Payload::Exclude {
                    origin: origin(3, 1),
                    cutoff_seq: 2,
                    votes: 2,
                    lowest_hub: ServerId(1),
                },
                ..event()
            }],
            events: vec![event()],
            state_hash_at_end: [7; 32],
            blobs: vec![SideState {
                state: State::new(),
            }],
        };
        let bytes = encode(&data);
        // Split into small chunks and reassemble, as the snapshot transfer does.
        let chunks: Vec<SnapshotChunk> = bytes
            .chunks(5)
            .enumerate()
            .map(|(i, c)| SnapshotChunk {
                request_id: 1,
                index: i as u32,
                total: bytes.len().div_ceil(5) as u32,
                data: c.to_vec(),
            })
            .collect();
        let joined: Vec<u8> = chunks.iter().flat_map(|c| c.data.clone()).collect();
        assert_eq!(decode::<SnapshotData>(&joined), Ok(data));
    }

    #[test]
    fn full_snapshot_chunk_fits_in_a_frame() {
        // Worst-case varints for every header field.
        let chunk = SnapshotChunk {
            request_id: u64::MAX,
            index: u32::MAX,
            total: u32::MAX,
            data: vec![0x55; SNAPSHOT_CHUNK_BYTES],
        };
        let bytes = Frame::Snapshot(chunk.clone()).encode();
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        assert!(len <= MAX_FRAME_LEN, "{len}");
        let mut dec = FrameDecoder::new();
        dec.push(&bytes);
        assert_eq!(dec.next_frame(), Ok(Some(Frame::Snapshot(chunk))));
    }

    #[test]
    fn bye_body_roundtrip() {
        let b = Bye {
            reason: "shutting down".into(),
        };
        roundtrip(&b);
        assert_eq!(encode(&Bye { reason: "x".into() }), vec![1, b'x']);
    }

    #[test]
    fn frame_enum_roundtrip_each_variant() {
        let frames = [
            Frame::Hello(hello()),
            Frame::Event(event()),
            Frame::Ack(Ack {
                origin: origin(1, 2),
                seq: 1,
            }),
            Frame::Digest(digest()),
            Frame::ReplayRequest(ReplayRequest {
                origin: origin(1, 2),
                from_seq: 1,
                to_seq: 2,
            }),
            Frame::SnapshotRequest(SnapshotRequest {
                request_id: 3,
                blob: None,
            }),
            Frame::Snapshot(SnapshotChunk {
                request_id: 3,
                index: 0,
                total: 1,
                data: vec![1],
            }),
            Frame::Bye(Bye { reason: "b".into() }),
            Frame::Message(message()),
            Frame::Query(query()),
            Frame::QueryReply(query_reply()),
            Frame::Echo(echo()),
        ];
        for (i, f) in frames.iter().enumerate() {
            let bytes = encode(f);
            // Variant index (0-based) is the wire kind byte minus one.
            assert_eq!(bytes[0] as usize, i, "{f:?}");
            roundtrip(f);
        }
    }

    #[test]
    fn frame_error_messages() {
        assert_eq!(FrameError::FrameTooLarge(5).to_string(), "frame too large");
        assert_eq!(
            FrameError::BadVersion(2).to_string(),
            "bad protocol version 2"
        );
        assert_eq!(
            FrameError::UnknownKind(12).to_string(),
            "unknown frame kind 12"
        );
        assert_eq!(FrameError::Decode("x".into()).to_string(), "decode: x");
        assert_eq!(
            FrameError::BadPreamble("x".into()).to_string(),
            "bad version preamble: x"
        );
    }

    #[test]
    fn frame_decoder_new_reads_the_current_version() {
        assert_eq!(
            FrameDecoder::new().version(),
            Some(ProtocolVersion::CURRENT)
        );
        assert_eq!(
            FrameDecoder::new(),
            FrameDecoder::at(ProtocolVersion::CURRENT)
        );
        assert_eq!(FrameDecoder::awaiting_preamble(), FrameDecoder::default());
        assert_eq!(FrameDecoder::awaiting_preamble().version(), None);
    }

    #[test]
    fn this_build_speaks_protocols_1_to_3_and_has_a_codec_for_its_range() {
        assert_eq!(ProtocolVersion::CURRENT, ProtocolVersion(3));
        assert_eq!(ProtocolVersion::CURRENT, ProtocolVersion::V3);
        assert_eq!(ProtocolVersion::CURRENT.byte(), PROTOCOL_VERSION);
        let ProtocolRange { min, max } = ProtocolRange::BUILD;
        assert_eq!(min, ProtocolVersion::V1);
        assert_eq!(max, ProtocolVersion::CURRENT);
        for v in min.0..=max.0 {
            assert!(ProtocolVersion(v).codec().is_some(), "{v}");
        }
        assert_eq!(ProtocolVersion(0).codec(), None);
        assert_eq!(ProtocolVersion(5).codec(), None);
        assert!(ProtocolRange::BUILD.contains(ProtocolVersion::V1));
        assert!(ProtocolRange::BUILD.contains(ProtocolVersion::V2));
        assert!(ProtocolRange::BUILD.contains(ProtocolVersion::V3));
        assert!(!ProtocolRange::BUILD.contains(ProtocolVersion::TEST_NEXT));
        assert!(!ProtocolVersion::V2.carries_msg_positions());
        assert!(ProtocolVersion::V3.carries_msg_positions());
    }

    fn range(min: u16, max: u16) -> ProtocolRange {
        ProtocolRange {
            min: ProtocolVersion(min),
            max: ProtocolVersion(max),
        }
    }

    #[test]
    fn negotiation_takes_the_highest_common_version() {
        for (a, b, want) in [
            (range(3, 3), range(3, 3), Some(3)),
            // A rolling upgrade: the new build also speaks the old protocol.
            (range(3, 4), range(3, 3), Some(3)),
            (range(3, 4), range(3, 4), Some(4)),
            (range(4, 5), range(3, 4), Some(4)),
            (range(2, 9), range(5, 6), Some(6)),
            // No common version.
            (range(4, 4), range(3, 3), None),
            (range(5, 6), range(3, 4), None),
        ] {
            let got = a.negotiate(b).ok().map(|v| v.0);
            assert_eq!(got, want, "{a:?} with {b:?}");
            // Both ends come to the same answer.
            assert_eq!(b.negotiate(a).ok().map(|v| v.0), want, "{b:?} with {a:?}");
        }
        // A malformed peer range is refused.
        assert!(range(3, 3).negotiate(range(4, 3)).is_err());
        assert!(range(3, 3).negotiate(range(0, 3)).is_err());
        let e = range(3, 3).negotiate(range(5, 6)).expect_err("disjoint");
        assert_eq!(
            e.to_string(),
            "no common mesh protocol: the peer speaks 5 to 6, this server 3"
        );
    }

    #[test]
    fn preamble_exact_bytes_and_roundtrip() {
        let p = Preamble {
            protocols: range(3, 4),
            build: "ircu3 0.1.0".into(),
        };
        let bytes = p.encode();
        let mut want = vec![0, 0, 0, 22, 0, 0, b'M', b'E', b'S', b'H', 0, 3, 0, 4, 11];
        want.extend_from_slice(b"ircu3 0.1.0");
        assert_eq!(bytes, want);
        let mut dec = FrameDecoder::awaiting_preamble();
        dec.push(&bytes);
        assert_eq!(dec.next_preamble(), Ok(Some(p)));
        assert_eq!(dec, FrameDecoder::awaiting_preamble(), "fully consumed");
        let ours = Preamble::ours(ProtocolRange::BUILD);
        assert_eq!(ours.protocols, ProtocolRange::BUILD);
        assert!(ours.build.starts_with("ircu3 "), "{}", ours.build);
    }

    /// The preamble's fixed part is read the same way by every build: later fields after the build are skipped, a
    /// long build string is cut at a character boundary.
    #[test]
    fn preamble_ignores_trailing_bytes_and_caps_the_build() {
        let mut bytes = Preamble {
            protocols: range(7, 9),
            build: "x".into(),
        }
        .encode();
        bytes.extend_from_slice(&[1, 2, 3]);
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) + 3;
        bytes[..4].copy_from_slice(&len.to_be_bytes());
        bytes.extend(Frame::Bye(Bye { reason: "x".into() }).encode());
        let mut dec = FrameDecoder::awaiting_preamble();
        dec.push(&bytes);
        let p = dec.next_preamble().expect("ok").expect("whole");
        assert_eq!(p.protocols, range(7, 9));
        assert_eq!(p.build, "x");
        dec.set_version(ProtocolVersion::CURRENT);
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::Bye(Bye { reason: "x".into() })))
        );
        let long = Preamble {
            protocols: range(3, 3),
            build: "\u{e9}".repeat(40),
        };
        let mut dec = FrameDecoder::awaiting_preamble();
        dec.push(&long.encode());
        let p = dec.next_preamble().expect("ok").expect("whole");
        assert_eq!(p.build, "\u{e9}".repeat(32));
    }

    #[test]
    fn preamble_fed_one_byte_at_a_time() {
        let bytes = Preamble::ours(ProtocolRange::BUILD).encode();
        let mut dec = FrameDecoder::awaiting_preamble();
        for (i, b) in bytes.iter().enumerate() {
            dec.push(std::slice::from_ref(b));
            let got = dec.next_preamble().expect("decode");
            assert_eq!(got.is_some(), i == bytes.len() - 1, "byte {i}");
        }
    }

    #[test]
    fn bad_preambles_are_refused() {
        // A build from before the preamble sends its Hello first: refused from the header alone.
        let mut dec = FrameDecoder::awaiting_preamble();
        dec.push(&raw(2, 1, &[0; 40])[..6]);
        let e = dec.next_preamble().expect_err("old build");
        assert_eq!(
            e.to_string(),
            "bad version preamble: a protocol 2 frame came first (a build without version negotiation)"
        );
        // Poisoned.
        assert_eq!(dec.next_preamble(), Err(e));
        let good = Preamble::ours(ProtocolRange::BUILD).encode();
        let mut long = good.clone();
        long[..4].copy_from_slice(&(MAX_PREAMBLE_LEN + 1).to_be_bytes());
        let mut magic = good.clone();
        magic[6] = b'X';
        let mut short = good.clone();
        short[14] = 200; // a build length beyond the preamble
        let mut utf8 = good;
        utf8[15] = 0xff;
        for (bytes, why) in [
            (long, "too long"),
            (magic, "bad magic"),
            (short, "too short"),
            (utf8, "build is not UTF-8"),
        ] {
            let mut dec = FrameDecoder::awaiting_preamble();
            dec.push(&bytes);
            assert_eq!(
                dec.next_preamble(),
                Err(FrameError::BadPreamble(why.into())),
                "{why}"
            );
        }
        // Reading frames before a version is negotiated is refused.
        assert_eq!(
            FrameDecoder::awaiting_preamble().next_frame(),
            Err(FrameError::NotNegotiated)
        );
    }

    /// Each version has its own encoding: protocol 2 adds a topology's version to protocol 1, protocol 3 lays out
    /// protocol 2's kinds as 2 does, the test protocol's frames are protocol 3's with a marker, and a decoder accepts
    /// only the version it was set to.
    #[test]
    fn frames_are_encoded_and_decoded_per_version() {
        const VERSIONS: [ProtocolVersion; 4] = [
            ProtocolVersion::V1,
            ProtocolVersion::V2,
            ProtocolVersion::V3,
            ProtocolVersion::TEST_NEXT,
        ];
        let mut frames = all_frames();
        frames.push(Frame::Digest(digest_with_reports()));
        for f in frames {
            let [v1, v2, v3, next] = VERSIONS.map(|v| f.encode_as(v));
            assert_eq!(v3, f.encode());
            assert_eq!((v1[4], v2[4], v3[4], next[4]), (1, 2, 3, 4));
            assert_eq!(v3[5..], v2[5..]);
            assert_eq!(next.last(), Some(&TEST_NEXT_MARKER));
            assert_eq!(next[5..next.len() - 1], v3[5..]);
            // Protocol 2 differs only in a topology's version (here none: one byte, the option's tag).
            let topologies = match &f {
                Frame::Digest(d) => d
                    .entries
                    .iter()
                    .filter(|e| e.report.as_ref().is_some_and(|r| r.topology.is_some()))
                    .count(),
                _ => 0,
            };
            assert_eq!(v2.len(), v1.len() + topologies, "{f:?}");
            for (bytes, v) in [&v1, &v2, &v3, &next].into_iter().zip(VERSIONS) {
                for at in VERSIONS {
                    let mut dec = FrameDecoder::at(at);
                    dec.push(bytes);
                    let want = if at == v {
                        Ok(Some(f.clone()))
                    } else {
                        Err(FrameError::BadVersion(v.byte()))
                    };
                    assert_eq!(dec.next_frame(), want, "{v} read at {at}");
                }
            }
        }
        let snapshot = SnapshotData {
            base: State::new(),
            base_frontier: stamp(1, 0),
            base_seq_vector: BTreeMap::new(),
            base_fences: Vec::new(),
            events: vec![event()],
            state_hash_at_end: [1; 32],
            blobs: Vec::new(),
        };
        for v in VERSIONS {
            let bytes = snapshot.encode_as(v);
            assert_eq!(SnapshotData::decode_as(&bytes, v), Ok(snapshot.clone()));
        }
        assert_eq!(
            SnapshotData::decode_as(&[], ProtocolVersion(5)),
            Err(FrameError::Unsupported(5))
        );
    }

    /// While switching, a decoder takes frames of the link's version until the first of the new one, and from then
    /// on only the new one; a version that is neither is refused.
    #[test]
    fn a_switching_decoder_moves_at_the_first_frame_of_the_new_version() {
        let ack = Frame::Ack(Ack {
            origin: origin(1, 2),
            seq: 1,
        });
        let mut dec = FrameDecoder::new();
        dec.expect_switch(ProtocolVersion::TEST_NEXT);
        assert_eq!(dec.switching_to(), Some(ProtocolVersion::TEST_NEXT));
        let mut bytes = ack.encode();
        bytes.extend(ack.encode());
        bytes.extend(ack.encode_as(ProtocolVersion::TEST_NEXT));
        bytes.extend(ack.encode_as(ProtocolVersion::TEST_NEXT));
        dec.push(&bytes);
        for _ in 0..2 {
            assert_eq!(dec.next_frame(), Ok(Some(ack.clone())));
            assert_eq!(dec.version(), Some(ProtocolVersion::CURRENT));
        }
        assert_eq!(dec.next_frame(), Ok(Some(ack.clone())));
        assert_eq!(dec.version(), Some(ProtocolVersion::TEST_NEXT));
        assert_eq!(dec.switching_to(), None);
        assert_eq!(dec.next_frame(), Ok(Some(ack.clone())));
        assert_eq!(dec.next_frame(), Ok(None));
        // Back to the old version after the switch: refused.
        dec.push(&ack.encode());
        assert_eq!(dec.next_frame(), Err(FrameError::BadVersion(3)));
        // Neither version while switching.
        let mut dec = FrameDecoder::new();
        dec.expect_switch(ProtocolVersion::TEST_NEXT);
        dec.push(&raw(1, 3, &[1, 2, 1]));
        assert_eq!(dec.next_frame(), Err(FrameError::BadVersion(1)));
        // Switching to the version already read ends a pending switch.
        let mut dec = FrameDecoder::new();
        dec.expect_switch(ProtocolVersion::TEST_NEXT);
        dec.expect_switch(ProtocolVersion::CURRENT);
        assert_eq!(dec.switching_to(), None);
        // A decoder handed over mid-switch keeps it.
        let mut dec = FrameDecoder::new();
        dec.expect_switch(ProtocolVersion::TEST_NEXT);
        let copy: FrameDecoder =
            serde_json::from_value(serde_json::to_value(&dec).expect("json")).expect("decoder");
        assert_eq!(copy, dec);
        // A decoder from a build without the field reads as not switching.
        let old: FrameDecoder =
            serde_json::from_value(serde_json::json!({ "buf": [], "version": 3 })).expect("old");
        assert_eq!(old, FrameDecoder::new());
    }

    fn all_frames() -> Vec<Frame> {
        vec![
            Frame::Hello(hello()),
            Frame::Event(event()),
            Frame::Ack(Ack {
                origin: origin(1, 2),
                seq: 1,
            }),
            Frame::Digest(digest()),
            Frame::ReplayRequest(ReplayRequest {
                origin: origin(1, 2),
                from_seq: 1,
                to_seq: 2,
            }),
            Frame::SnapshotRequest(SnapshotRequest {
                request_id: 3,
                blob: None,
            }),
            Frame::Snapshot(SnapshotChunk {
                request_id: 3,
                index: 0,
                total: 1,
                data: vec![1, 2, 3],
            }),
            Frame::Bye(Bye { reason: "b".into() }),
            Frame::Message(message()),
            Frame::Query(query()),
            Frame::QueryReply(query_reply()),
            Frame::Echo(echo()),
            Frame::Protocol(ProtocolFrame::Offer(range(1, 2))),
            Frame::Protocol(ProtocolFrame::Accept(ProtocolVersion(2))),
        ]
    }

    fn echo() -> EchoFrame {
        EchoFrame {
            origin: origin(3, 4),
            branch: Some((origin(1, 2), 9)),
            of: 17,
        }
    }

    #[test]
    fn echo_body_bytes() {
        roundtrip(&echo());
        // Wire lock: origin (server, incarnation), branch (option tag, origin, seq), beacon number.
        assert_eq!(encode(&echo()), vec![3, 4, 1, 1, 2, 9, 17]);
        let unbranched = EchoFrame {
            branch: None,
            ..echo()
        };
        assert_eq!(encode(&unbranched), vec![3, 4, 0, 17]);
    }

    /// Every kind of protocol 1 is spoken in every version this build speaks, and kind 14 from protocol 3 on;
    /// encoding at another version, or a kind at a version without it, panics.
    #[test]
    fn every_kind_is_spoken_in_every_version_of_the_build() {
        for g in all_frames() {
            for v in [
                ProtocolVersion::V1,
                ProtocolVersion::V2,
                ProtocolVersion::V3,
                ProtocolVersion::TEST_NEXT,
            ] {
                let mut dec = FrameDecoder::at(v);
                dec.push(&g.encode_as(v));
                assert_eq!(dec.next_frame(), Ok(Some(g.clone())), "{g:?} at {v}");
            }
        }
        let p = Frame::MsgPositions(positions());
        for v in [ProtocolVersion::V3, ProtocolVersion::TEST_NEXT] {
            let mut dec = FrameDecoder::at(v);
            dec.push(&p.encode_as(v));
            assert_eq!(dec.next_frame(), Ok(Some(p.clone())), "at {v}");
        }
        for v in [ProtocolVersion::V1, ProtocolVersion::V2] {
            let r = std::panic::catch_unwind(|| p.encode_as(v));
            assert!(r.is_err(), "protocol {v} has no kind 14");
        }
        let f = Frame::Echo(echo());
        let r = std::panic::catch_unwind(|| f.encode_as(ProtocolVersion(5)));
        assert!(r.is_err(), "protocol 5 is not spoken");
    }

    fn query() -> QueryFrame {
        QueryFrame {
            origin: origin(1, 2),
            id: RequestId(7),
            to: ServerId(3),
            ttl: 4,
            payload: b"WHOIS alice".to_vec(),
        }
    }

    fn query_reply() -> QueryReplyFrame {
        QueryReplyFrame {
            origin: origin(3, 4),
            to: origin(1, 2),
            id: RequestId(7),
            ttl: 4,
            payload: vec![0, 1, 2, 0xff],
        }
    }

    #[test]
    fn query_bodies_roundtrip_and_bytes() {
        roundtrip(&query());
        roundtrip(&query_reply());
        // Wire lock: origin (server, incarnation), id, to, ttl, payload length and bytes.
        let q = QueryFrame {
            payload: vec![9],
            ..query()
        };
        assert_eq!(encode(&q), vec![1, 2, 7, 3, 4, 1, 9]);
        let r = QueryReplyFrame {
            payload: Vec::new(),
            ..query_reply()
        };
        assert_eq!(encode(&r), vec![3, 4, 1, 2, 7, 4, 0]);
    }

    /// A query with the largest payload fits in a frame with room to spare.
    #[test]
    fn largest_query_fits_in_a_frame() {
        let q = QueryFrame {
            origin: origin(u32::MAX, u64::MAX),
            id: RequestId(u64::MAX),
            to: ServerId(u32::MAX),
            ttl: u16::MAX,
            payload: vec![0x55; crate::io::MAX_QUERY_PAYLOAD_BYTES],
        };
        let bytes = Frame::Query(q.clone()).encode();
        assert!(bytes.len() < MAX_FRAME_LEN as usize);
        let mut dec = FrameDecoder::new();
        dec.push(&bytes);
        assert_eq!(dec.next_frame(), Ok(Some(Frame::Query(q))));
    }

    fn message() -> Message {
        let mut tags = BTreeMap::new();
        tags.insert("+draft/reply".to_string(), "1-2-3".to_string());
        Message {
            origin: origin(1, 2),
            msg_seq: 4,
            stamp: stamp(1000, 1),
            after_seq: 7,
            from: SessionId(0x1234),
            target: MsgTarget::Channel("#chan".into()),
            kind: MsgKind::Notice,
            text: "hello".into(),
            tags,
        }
    }

    #[test]
    fn message_body_roundtrip_each_target_and_kind() {
        let mut m = message();
        roundtrip(&m);
        m.target = MsgTarget::User(SessionId(u128::MAX));
        for kind in [MsgKind::Privmsg, MsgKind::Notice, MsgKind::Tagmsg] {
            m.kind = kind;
            roundtrip(&m);
        }
        // Kinds and the broadcast target; variant indices are append-only.
        m.target = MsgTarget::Channel("#c".into());
        for kind in [MsgKind::Wallchops, MsgKind::Wallvoices] {
            m.kind = kind;
            roundtrip(&m);
        }
        m.target = MsgTarget::Broadcast;
        for kind in [MsgKind::Wallops, MsgKind::Wallusers] {
            m.kind = kind;
            roundtrip(&m);
        }
        for (i, kind) in [
            MsgKind::Privmsg,
            MsgKind::Notice,
            MsgKind::Tagmsg,
            MsgKind::Wallchops,
            MsgKind::Wallvoices,
            MsgKind::Wallops,
            MsgKind::Wallusers,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(encode(kind), vec![i as u8], "{kind:?}");
        }
        assert_eq!(encode(&MsgTarget::Broadcast), vec![2]);
        // The directed target, variant 3.
        m.target = MsgTarget::Directed {
            user: SessionId(7),
            name: "X@services.testnet".into(),
        };
        for kind in [MsgKind::Privmsg, MsgKind::Notice, MsgKind::Tagmsg] {
            m.kind = kind;
            roundtrip(&m);
        }
        assert_eq!(encode(&m.target)[0], 3);
    }

    #[test]
    fn decoder_accepts_kind_9_message() {
        let f = Frame::Message(message());
        let bytes = f.encode();
        assert_eq!(bytes[5], 9);
        let mut dec = FrameDecoder::new();
        dec.push(&bytes);
        assert_eq!(dec.next_frame(), Ok(Some(f)));
    }

    /// Hand-built frame bytes: BE length of (2 + body), version, kind, body.
    fn raw(version: u8, kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 2) as u32).to_be_bytes().to_vec();
        v.push(version);
        v.push(kind);
        v.extend_from_slice(body);
        v
    }

    fn decode_all(dec: &mut FrameDecoder) -> Result<Vec<Frame>, FrameError> {
        let mut out = Vec::new();
        while let Some(f) = dec.next_frame()? {
            out.push(f);
        }
        Ok(out)
    }

    #[test]
    fn frame_kind_bytes() {
        let kinds: Vec<u8> = all_frames().iter().map(Frame::kind).collect();
        assert_eq!(kinds, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 13]);
    }

    #[test]
    fn frame_encode_exact_bytes() {
        let f = Frame::Ack(Ack {
            origin: origin(1, 2),
            seq: 3,
        });
        assert_eq!(f.encode(), vec![0, 0, 0, 5, 3, 3, 1, 2, 3]);
        let f = Frame::Bye(Bye { reason: "x".into() });
        assert_eq!(f.encode(), vec![0, 0, 0, 4, 3, 8, 1, b'x']);
        // Body is the inner struct, not the enum: matches the body encoding exactly.
        for f in all_frames() {
            let bytes = f.encode();
            let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            assert_eq!(len, bytes.len() - 4);
            assert_eq!(bytes[4], PROTOCOL_VERSION);
            assert_eq!(bytes[5], f.kind());
        }
    }

    #[test]
    fn frame_roundtrip_each_kind() {
        for f in all_frames() {
            let mut dec = FrameDecoder::new();
            dec.push(&f.encode());
            assert_eq!(dec.next_frame(), Ok(Some(f.clone())));
            assert_eq!(dec.next_frame(), Ok(None), "{f:?}");
            assert_eq!(dec, FrameDecoder::new(), "buffer fully consumed");
        }
    }

    #[test]
    fn decoder_handles_split_and_coalesced_chunks() {
        let frames = all_frames();
        let stream: Vec<u8> = frames.iter().flat_map(Frame::encode).collect();
        // Coalesced: everything in one push.
        let mut dec = FrameDecoder::new();
        dec.push(&stream);
        assert_eq!(decode_all(&mut dec), Ok(frames.clone()));
        // Split at every chunk size from 2 to 17, draining after each push.
        for size in 2..18 {
            let mut dec = FrameDecoder::new();
            let mut got = Vec::new();
            for chunk in stream.chunks(size) {
                dec.push(chunk);
                got.extend(decode_all(&mut dec).expect("decode"));
            }
            assert_eq!(got, frames, "chunk size {size}");
        }
    }

    #[test]
    fn decoder_fed_one_byte_at_a_time() {
        let frames = all_frames();
        let stream: Vec<u8> = frames.iter().flat_map(Frame::encode).collect();
        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        for b in &stream {
            dec.push(std::slice::from_ref(b));
            if let Some(f) = dec.next_frame().expect("decode") {
                got.push(f);
            }
        }
        assert_eq!(got, frames);
        assert_eq!(dec.next_frame(), Ok(None));
    }

    #[test]
    fn decoder_needs_more_bytes_for_partial_prefix() {
        let mut dec = FrameDecoder::new();
        assert_eq!(dec.next_frame(), Ok(None));
        dec.push(&[0, 0, 0]);
        assert_eq!(dec.next_frame(), Ok(None));
    }

    #[test]
    fn oversized_frame_rejected() {
        let mut dec = FrameDecoder::new();
        // Detected from the 4-byte prefix alone, before any body arrives.
        dec.push(&(MAX_FRAME_LEN + 1).to_be_bytes());
        assert_eq!(
            dec.next_frame(),
            Err(FrameError::FrameTooLarge(MAX_FRAME_LEN + 1))
        );
        let mut dec = FrameDecoder::new();
        dec.push(&u32::MAX.to_be_bytes());
        assert_eq!(dec.next_frame(), Err(FrameError::FrameTooLarge(u32::MAX)));
    }

    #[test]
    fn max_len_frame_is_accepted() {
        // A Snapshot chunk whose length prefix is exactly MAX_FRAME_LEN.
        let mut chunk = SnapshotChunk {
            request_id: 1,
            index: 0,
            total: 1,
            data: vec![],
        };
        // Overhead: request_id, index, total (1 byte each) + varint length of data (3 bytes).
        chunk.data = vec![0xaa; MAX_FRAME_LEN as usize - 2 - 3 - 3];
        let bytes = Frame::Snapshot(chunk.clone()).encode();
        assert_eq!(
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            MAX_FRAME_LEN
        );
        let mut dec = FrameDecoder::new();
        dec.push(&bytes);
        assert_eq!(dec.next_frame(), Ok(Some(Frame::Snapshot(chunk))));
    }

    #[test]
    fn bad_version_rejected() {
        // Any version but the negotiated one: another protocol, and 0 (the preamble's).
        for version in [0, 1, 2, 4, 5, 6] {
            let mut dec = FrameDecoder::new();
            dec.push(&raw(version, 8, &[1, b'x']));
            assert_eq!(dec.next_frame(), Err(FrameError::BadVersion(version)));
        }
    }

    #[test]
    fn bad_version_detected_before_body_arrives() {
        let mut dec = FrameDecoder::new();
        dec.push(&raw(7, 8, &[1, b'x'])[..5]);
        assert_eq!(dec.next_frame(), Err(FrameError::BadVersion(7)));
    }

    #[test]
    fn unknown_kind_rejected() {
        for kind in [0, 15, 255] {
            let mut dec = FrameDecoder::new();
            dec.push(&raw(PROTOCOL_VERSION, kind, &[1, b'x']));
            assert_eq!(dec.next_frame(), Err(FrameError::UnknownKind(kind)));
        }
        // Kind 14 is protocol 3's: protocols 1 and 2 do not know it.
        for version in [ProtocolVersion::V1, ProtocolVersion::V2] {
            let mut dec = FrameDecoder::at(version);
            dec.push(&raw(version.byte(), 14, &[0]));
            assert_eq!(dec.next_frame(), Err(FrameError::UnknownKind(14)));
        }
    }

    #[test]
    fn zero_length_frame_rejected() {
        for len in [0u32, 1] {
            let mut dec = FrameDecoder::new();
            dec.push(&len.to_be_bytes());
            assert_eq!(
                dec.next_frame(),
                Err(FrameError::Decode("frame too short".into()))
            );
        }
    }

    #[test]
    fn empty_body_is_decode_error() {
        // Header only: every body except an empty struct needs bytes.
        for kind in 1..=14 {
            let mut dec = FrameDecoder::new();
            dec.push(&raw(PROTOCOL_VERSION, kind, &[]));
            assert!(
                matches!(dec.next_frame(), Err(FrameError::Decode(_))),
                "kind {kind}"
            );
        }
    }

    #[test]
    fn truncated_body_is_decode_error() {
        // Length prefix claims fewer body bytes than the struct needs.
        let full = Frame::Hello(hello()).encode();
        let body = &full[6..full.len() - 1];
        let mut dec = FrameDecoder::new();
        dec.push(&raw(PROTOCOL_VERSION, 1, body));
        assert!(matches!(dec.next_frame(), Err(FrameError::Decode(_))));
    }

    #[test]
    fn trailing_body_bytes_are_decode_error() {
        let mut dec = FrameDecoder::new();
        dec.push(&raw(PROTOCOL_VERSION, 8, &[1, b'x', 0]));
        assert!(matches!(dec.next_frame(), Err(FrameError::Decode(_))));
    }

    #[test]
    fn incomplete_body_waits_for_more() {
        let full = Frame::Hello(hello()).encode();
        let mut dec = FrameDecoder::new();
        dec.push(&full[..full.len() - 1]);
        assert_eq!(dec.next_frame(), Ok(None));
        dec.push(&full[full.len() - 1..]);
        assert_eq!(dec.next_frame(), Ok(Some(Frame::Hello(hello()))));
    }

    #[test]
    fn decoder_is_poisoned_after_error() {
        let good = Frame::Bye(Bye { reason: "x".into() }).encode();
        let mut dec = FrameDecoder::new();
        dec.push(&good);
        dec.push(&raw(PROTOCOL_VERSION, 15, &[0]));
        dec.push(&good);
        assert_eq!(
            dec.next_frame(),
            Ok(Some(Frame::Bye(Bye { reason: "x".into() })))
        );
        assert_eq!(dec.next_frame(), Err(FrameError::UnknownKind(15)));
        dec.push(&good);
        assert_eq!(dec.next_frame(), Err(FrameError::UnknownKind(15)));
        assert_eq!(dec.next_frame(), Err(FrameError::UnknownKind(15)));
    }
}
