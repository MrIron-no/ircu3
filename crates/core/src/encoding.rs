//! Canonical encoding: postcard bodies over `BTreeMap`-only types, append-only enum variants.

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Postcard encoding. Infallible for the crate's types (they use no serde features postcard
/// rejects), so a failure is a programming error.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).expect("postcard encoding of an ircu3 type cannot fail")
}

/// Postcard decoding. Trailing bytes after the value are an error.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DecodeError> {
    let (value, rest) =
        postcard::take_from_bytes::<T>(bytes).map_err(|e| DecodeError(e.to_string()))?;
    if !rest.is_empty() {
        return Err(DecodeError(format!("{} trailing bytes", rest.len())));
    }
    Ok(value)
}

/// blake3(encode(value)).
pub fn canonical_hash<T: Serialize + ?Sized>(value: &T) -> [u8; 32] {
    hash_bytes(&encode(value))
}

/// blake3 of raw bytes; used by the sim trace hash.
pub fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// 64 lowercase hex digits.
pub fn hex32(hash: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in hash {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("decode error: {0}")]
pub struct DecodeError(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = encode(&7u64);
        assert_eq!(decode::<u64>(&bytes), Ok(7));
        bytes.push(0);
        assert!(decode::<u64>(&bytes).is_err());
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let bytes = encode(&String::from("hello"));
        assert!(decode::<String>(&bytes[..bytes.len() - 1]).is_err());
    }

    use std::collections::BTreeMap;

    use proptest::prelude::*;

    // Official BLAKE3 test vectors (test_vectors.json, default hash, 32-byte output).
    const BLAKE3_EMPTY: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    const BLAKE3_ONE_ZERO_BYTE: &str =
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213";

    #[test]
    fn hex32_known_answers() {
        assert_eq!(hex32(&[0u8; 32]), "0".repeat(64));
        assert_eq!(hex32(&[0xffu8; 32]), "f".repeat(64));
        let mut h = [0u8; 32];
        h[0] = 0x01;
        h[1] = 0xab;
        h[31] = 0x9f;
        let s = hex32(&h);
        assert_eq!(s.len(), 64);
        assert!(s.starts_with("01ab0000"));
        assert!(s.ends_with("009f"));
        assert_eq!(s, s.to_lowercase());
    }

    #[test]
    fn hash_bytes_known_answers() {
        assert_eq!(hex32(&hash_bytes(b"")), BLAKE3_EMPTY);
        assert_eq!(hex32(&hash_bytes(&[0u8])), BLAKE3_ONE_ZERO_BYTE);
    }

    #[test]
    fn canonical_hash_known_answer_from_test_vector() {
        // postcard encodes 0u64 as the single varint byte 0x00.
        assert_eq!(encode(&0u64), vec![0x00]);
        assert_eq!(hex32(&canonical_hash(&0u64)), BLAKE3_ONE_ZERO_BYTE);
        // An empty sequence encodes as its length, varint 0.
        assert_eq!(
            hex32(&canonical_hash(&Vec::<u8>::new())),
            BLAKE3_ONE_ZERO_BYTE
        );
    }

    #[test]
    fn canonical_hash_is_hash_of_encoding() {
        let v: (u32, String) = (300, "abc".into());
        // 300 = varint [0xac, 0x02]; "abc" = len 3 then bytes.
        let expected_bytes = vec![0xac, 0x02, 0x03, b'a', b'b', b'c'];
        assert_eq!(encode(&v), expected_bytes);
        assert_eq!(canonical_hash(&v), hash_bytes(&expected_bytes));
    }

    #[test]
    fn canonical_hash_of_event_is_stable() {
        use crate::event::{Event, Payload};
        use crate::hlc::Stamp;
        use crate::ids::{Incarnation, OriginId, ServerId};
        let ev = Event {
            origin: OriginId {
                server: ServerId(1),
                incarnation: Incarnation(2),
            },
            seq: 3,
            stamp: Stamp {
                wall_ms: 4,
                counter: 5,
                server: ServerId(6),
                incarnation: Incarnation(7),
            },
            session: None,
            payload: Payload::Probe { value: 8 },
        };
        // Hand-derived postcard layout: origin (1, 2), seq 3, stamp (4, 5, 6, 7), None = 0,
        // variant index 0 (Probe), value 8.
        let expected_bytes = vec![1, 2, 3, 4, 5, 6, 7, 0, 0, 8];
        assert_eq!(encode(&ev), expected_bytes);
        assert_eq!(canonical_hash(&ev), hash_bytes(&expected_bytes));
        // Golden value: changes if the encoding or the hash function ever changes.
        assert_eq!(
            hex32(&canonical_hash(&ev)),
            "931fc03a80d3c445f652616ca45a80a5da080d53d52f45c256b8415781ff234d"
        );
    }

    proptest! {
        #[test]
        fn encoding_is_deterministic_for_equal_values(
            entries in proptest::collection::vec((any::<u64>(), ".*"), 0..16)
        ) {
            // Same logical map built in two different insertion orders.
            let forward: BTreeMap<u64, String> = entries.into_iter().collect();
            let backward: BTreeMap<u64, String> =
                forward.iter().rev().map(|(k, v)| (*k, v.clone())).collect();
            prop_assert_eq!(&forward, &backward);
            prop_assert_eq!(encode(&forward), encode(&backward));
            prop_assert_eq!(encode(&forward), encode(&forward.clone()));
            prop_assert_eq!(canonical_hash(&forward), canonical_hash(&backward));
        }
    }
}
