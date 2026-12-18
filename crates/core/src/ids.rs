//! Identifiers and time: `ServerId`, `Incarnation`, `OriginId`, `SessionId`, `Generation`, `AttachId` and `Time`.
//!
//! `OriginId` and `SessionId` serialize differently for human-readable formats (JSON: strings, so
//! they can be map keys) and binary formats (postcard: tuple / `u128`).

use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Configured numeric server id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ServerId(pub u32);

/// Process incarnation of a server (Unix ms at start in `ircd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Incarnation(pub u64);

/// Session generation used by the apply generation fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(pub u32);

/// Producer of an event stream. Ord: server, then incarnation (field order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OriginId {
    pub server: ServerId,
    pub incarnation: Incarnation,
}

impl fmt::Display for OriginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.server.0, self.incarnation.0)
    }
}

impl FromStr for OriginId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || IdParseError::Origin(s.to_string());
        let (server, incarnation) = s.split_once(':').ok_or_else(bad)?;
        let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if !digits(server) || !digits(incarnation) {
            return Err(bad());
        }
        Ok(OriginId {
            server: ServerId(server.parse().map_err(|_| bad())?),
            incarnation: Incarnation(incarnation.parse().map_err(|_| bad())?),
        })
    }
}

impl Serialize for OriginId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            (self.server.0, self.incarnation.0).serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for OriginId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(D::Error::custom)
        } else {
            let (server, incarnation) = <(u32, u64)>::deserialize(deserializer)?;
            Ok(OriginId {
                server: ServerId(server),
                incarnation: Incarnation(incarnation),
            })
        }
    }
}

/// 128-bit session id. Human-readable: exactly 32 lowercase hex digits. Postcard: `u128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub u128);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl FromStr for SessionId {
    type Err = IdParseError;

    /// Requires exactly 32 hex digits, lowercase only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ok = s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !ok {
            return Err(IdParseError::Session(s.to_string()));
        }
        u128::from_str_radix(s, 16)
            .map(SessionId)
            .map_err(|_| IdParseError::Session(s.to_string()))
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(D::Error::custom)
        } else {
            u128::deserialize(deserializer).map(SessionId)
        }
    }
}

/// One connection attached to a Hydra session (hydra.md): the origin of the server that holds it and a
/// number unique per origin (the node picks it; the primary attachment `HydraEnable` creates takes that event's
/// seq). Ord: origin, then `n`. Human-readable: `server:incarnation/n` (so it can be a JSON map key); postcard:
/// `(origin, n)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttachId {
    pub origin: OriginId,
    pub n: u64,
}

impl fmt::Display for AttachId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.origin, self.n)
    }
}

impl FromStr for AttachId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || IdParseError::Attach(s.to_string());
        let (origin, n) = s.split_once('/').ok_or_else(bad)?;
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        Ok(AttachId {
            origin: origin.parse().map_err(|_| bad())?,
            n: n.parse().map_err(|_| bad())?,
        })
    }
}

impl Serialize for AttachId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            (self.origin, self.n).serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for AttachId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(D::Error::custom)
        } else {
            let (origin, n) = <(OriginId, u64)>::deserialize(deserializer)?;
            Ok(AttachId { origin, n })
        }
    }
}

/// Passed into every `Node::handle` call. Never read from the OS inside core/node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Time {
    pub wall_ms: u64,
    pub mono_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdParseError {
    #[error("bad origin id: {0}")]
    Origin(String),
    #[error("bad session id: {0}")]
    Session(String),
    #[error("bad attach id: {0}")]
    Attach(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn origin(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    #[test]
    fn origin_display_and_parse() {
        let o = origin(1, 1_767_225_600_000);
        assert_eq!(o.to_string(), "1:1767225600000");
        assert_eq!("1:1767225600000".parse::<OriginId>(), Ok(o));
    }

    #[test]
    fn origin_parse_rejects_malformed() {
        for bad in [
            "",
            "1",
            "1:",
            ":1",
            "a:1",
            "1:b",
            "1:2:3",
            "-1:2",
            "+1:2",
            "4294967296:1",
        ] {
            assert!(bad.parse::<OriginId>().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn origin_ord_is_server_then_incarnation() {
        assert!(origin(1, 9) < origin(2, 0));
        assert!(origin(1, 1) < origin(1, 2));
    }

    #[test]
    fn origin_json_is_string_and_map_key() {
        let o = origin(3, 42);
        assert_eq!(serde_json::to_string(&o).ok(), Some("\"3:42\"".into()));
        let mut m = BTreeMap::new();
        m.insert(o, 7u64);
        let json = serde_json::to_string(&m).ok();
        assert_eq!(json.as_deref(), Some(r#"{"3:42":7}"#));
        let back: BTreeMap<OriginId, u64> =
            serde_json::from_str(r#"{"3:42":7}"#).expect("parse map");
        assert_eq!(back, m);
    }

    #[test]
    fn origin_postcard_is_tuple() {
        let o = origin(3, 42);
        let bytes = postcard::to_allocvec(&o).expect("encode");
        assert_eq!(
            bytes,
            postcard::to_allocvec(&(3u32, 42u64)).expect("encode")
        );
        assert_eq!(postcard::from_bytes::<OriginId>(&bytes).ok(), Some(o));
    }

    #[test]
    fn session_display_and_parse() {
        let s = SessionId(0xab);
        assert_eq!(s.to_string(), "000000000000000000000000000000ab");
        assert_eq!(
            "000000000000000000000000000000ab".parse::<SessionId>(),
            Ok(s)
        );
        let max = SessionId(u128::MAX);
        assert_eq!(max.to_string().parse::<SessionId>(), Ok(max));
    }

    #[test]
    fn session_parse_rejects_malformed() {
        for bad in [
            "",
            "ab",
            "000000000000000000000000000000AB",
            "0000000000000000000000000000000g",
            "0000000000000000000000000000000ab",
            "+0000000000000000000000000000000",
        ] {
            assert!(bad.parse::<SessionId>().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn session_json_and_postcard() {
        let s = SessionId(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let json = serde_json::to_string(&s).expect("json");
        assert_eq!(json, "\"0123456789abcdef0123456789abcdef\"");
        assert_eq!(serde_json::from_str::<SessionId>(&json).ok(), Some(s));
        assert!(serde_json::from_str::<SessionId>("\"ABC\"").is_err());
        let bytes = postcard::to_allocvec(&s).expect("encode");
        assert_eq!(bytes, postcard::to_allocvec(&s.0).expect("encode"));
        assert_eq!(postcard::from_bytes::<SessionId>(&bytes).ok(), Some(s));
    }

    #[test]
    fn attach_id_display_parse_json_and_postcard() {
        let a = AttachId {
            origin: origin(3, 42),
            n: 7,
        };
        assert_eq!(a.to_string(), "3:42/7");
        assert_eq!("3:42/7".parse::<AttachId>(), Ok(a));
        for bad in [
            "", "3:42", "3:42/", "3/7", "3:42/x", "3:42/7/8", "3:42/-1", "/7",
        ] {
            assert!(bad.parse::<AttachId>().is_err(), "accepted {bad:?}");
        }
        let mut m = BTreeMap::new();
        m.insert(a, 1u8);
        let json = serde_json::to_string(&m).expect("json");
        assert_eq!(json, r#"{"3:42/7":1}"#);
        let back: BTreeMap<AttachId, u8> = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, m);
        let bytes = postcard::to_allocvec(&a).expect("encode");
        assert_eq!(
            bytes,
            postcard::to_allocvec(&((3u32, 42u64), 7u64)).expect("encode")
        );
        assert_eq!(postcard::from_bytes::<AttachId>(&bytes).ok(), Some(a));
        let next = AttachId {
            origin: origin(3, 42),
            n: 8,
        };
        let other = AttachId {
            origin: origin(4, 0),
            n: 0,
        };
        assert!(a < next && next < other, "origin, then n");
    }

    #[test]
    fn newtypes_are_transparent_in_json() {
        assert_eq!(serde_json::to_string(&ServerId(5)).ok(), Some("5".into()));
        assert_eq!(
            serde_json::to_string(&Incarnation(6)).ok(),
            Some("6".into())
        );
        assert_eq!(serde_json::to_string(&Generation(7)).ok(), Some("7".into()));
        let t = Time {
            wall_ms: 1,
            mono_ns: 2,
        };
        assert_eq!(
            serde_json::to_string(&t).ok(),
            Some(r#"{"wall_ms":1,"mono_ns":2}"#.into())
        );
    }
}
