//! Serde `with` modules for events kept in bulk (the log's archive, the node's audit of its own events): one byte
//! string holding the events in their wire encoding (`encoding`, postcard), in chunks encoded and decoded in
//! parallel, instead of one map per event.
//!
//! These collections are most of a long-running node's hot-reload blob (`docs/design/hot-reload.md`); as
//! MessagePack maps they are several times larger and slower to read. Events keep their wire encoding across
//! versions (payload variants are append-only), so the bytes stay readable by later binaries. The plain forms older
//! blobs hold (a sequence of events, a map of them by `(origin, seq)`) are still read. The byte form needs a format
//! with byte strings (MessagePack, postcard).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serializer};
use serde_bytes::Bytes;

use crate::encoding;
use crate::event::Event;
use crate::ids::OriginId;
use crate::par;

/// Events per chunk of the byte string.
const EVENTS_PER_CHUNK: usize = 8192;

/// The events as one byte string: the postcard encoding of a list of chunks, each chunk (a byte string) the postcard
/// encoding of up to [`EVENTS_PER_CHUNK`] events. Chunks are encoded and decoded on several threads (`par`).
fn to_bytes(events: &[&Event]) -> Vec<u8> {
    let chunks: Vec<&[&Event]> = events.chunks(EVENTS_PER_CHUNK).collect();
    let encoded = par::map_with(&chunks, 1, || (), |(), chunk| encoding::encode(chunk));
    let chunks: Vec<&Bytes> = encoded.iter().map(|chunk| Bytes::new(chunk)).collect();
    encoding::encode(&chunks)
}

fn from_bytes<E: de::Error>(bytes: &[u8]) -> Result<Vec<Event>, E> {
    let (chunks, rest) = postcard::take_from_bytes::<Vec<&Bytes>>(bytes).map_err(E::custom)?;
    if !rest.is_empty() {
        return Err(E::custom(format!("{} trailing bytes", rest.len())));
    }
    let decoded = par::map_with(
        &chunks,
        1,
        || (),
        |(), chunk| encoding::decode::<Vec<Event>>(chunk),
    );
    let mut events = Vec::with_capacity(chunks.len() * EVENTS_PER_CHUNK);
    for chunk in decoded {
        events.extend(chunk.map_err(E::custom)?);
    }
    Ok(events)
}

/// `Vec<Event>`; reads a plain sequence of events too.
pub fn serialize<S: Serializer>(events: &[Event], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(&to_bytes(&events.iter().collect::<Vec<_>>()))
}

/// See [`serialize`].
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Event>, D::Error> {
    deserializer.deserialize_bytes(SeqVisitor)
}

struct SeqVisitor;

impl<'de> Visitor<'de> for SeqVisitor {
    type Value = Vec<Event>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("events as bytes, or a sequence of them")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Vec<Event>, E> {
        from_bytes(bytes)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Event>, A::Error> {
        let mut events = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(e) = seq.next_element::<Event>()? {
            events.push(e);
        }
        Ok(events)
    }
}

/// `BTreeMap<(OriginId, u64), Event>` keyed by every event's `id()`: the events in key order; reads the map too.
pub mod by_id {
    use super::*;

    type ById = BTreeMap<(OriginId, u64), Event>;

    pub fn serialize<S: Serializer>(events: &ById, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&to_bytes(&events.values().collect::<Vec<_>>()))
    }

    /// See [`serialize`].
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ById, D::Error> {
        deserializer.deserialize_bytes(MapVisitor)
    }

    struct MapVisitor;

    impl<'de> Visitor<'de> for MapVisitor {
        type Value = ById;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("events as bytes, or a map of them by (origin, seq)")
        }

        fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<ById, E> {
            Ok(from_bytes(bytes)?
                .into_iter()
                .map(|e| (e.id(), e))
                .collect())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ById, A::Error> {
            let mut events = ById::new();
            while let Some((id, e)) = map.next_entry::<(OriginId, u64), Event>()? {
                events.insert(id, e);
            }
            Ok(events)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use crate::event::Payload;
    use crate::hlc::Stamp;
    use crate::ids::{Incarnation, ServerId};

    use super::*;

    fn events() -> Vec<Event> {
        many(5)
    }

    fn many(n: u64) -> Vec<Event> {
        let origin = OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        };
        (1..=n)
            .map(|seq| Event {
                origin,
                seq,
                stamp: Stamp {
                    wall_ms: seq * 10,
                    counter: 0,
                    server: origin.server,
                    incarnation: origin.incarnation,
                },
                session: None,
                payload: Payload::Probe { value: seq },
            })
            .collect()
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Plain {
        created: Vec<Event>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Bulk {
        #[serde(with = "crate::event_bytes")]
        created: Vec<Event>,
    }

    #[test]
    fn a_vec_is_one_byte_string_and_the_plain_sequence_still_reads() {
        let bulk = Bulk { created: events() };
        let bytes = rmp_serde::to_vec_named(&bulk).expect("msgpack");
        let plain = rmp_serde::to_vec_named(&Plain { created: events() }).expect("msgpack");
        assert!(
            bytes.len() * 2 < plain.len(),
            "{} vs {}",
            bytes.len(),
            plain.len()
        );
        assert_eq!(rmp_serde::from_slice::<Bulk>(&bytes).expect("bytes"), bulk);
        assert_eq!(rmp_serde::from_slice::<Bulk>(&plain).expect("plain"), bulk);
        let postcard = encoding::encode(&bulk);
        assert_eq!(encoding::decode::<Bulk>(&postcard).expect("postcard"), bulk);
    }

    #[test]
    fn many_chunks_keep_their_order() {
        let bulk = Bulk {
            created: many(3 * EVENTS_PER_CHUNK as u64 + 17),
        };
        let bytes = rmp_serde::to_vec_named(&bulk).expect("msgpack");
        assert_eq!(rmp_serde::from_slice::<Bulk>(&bytes).expect("bytes"), bulk);
        let by_id: BTreeMap<(OriginId, u64), Event> =
            bulk.created.iter().map(|e| (e.id(), e.clone())).collect();
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Archive {
            #[serde(with = "crate::event_bytes::by_id")]
            archive: BTreeMap<(OriginId, u64), Event>,
        }
        let archive = Archive { archive: by_id };
        let bytes = rmp_serde::to_vec_named(&archive).expect("msgpack");
        assert_eq!(
            rmp_serde::from_slice::<Archive>(&bytes).expect("bytes"),
            archive
        );
    }

    #[test]
    fn corrupt_bytes_are_an_error() {
        let mut bytes = rmp_serde::to_vec_named(&Bulk { created: events() }).expect("msgpack");
        let last = bytes.len() - 1;
        bytes.truncate(last);
        assert!(rmp_serde::from_slice::<Bulk>(&bytes).is_err());
    }
}
