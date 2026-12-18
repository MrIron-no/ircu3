//! The hot-reload handover codec (`docs/design/hot-reload.md`): MessagePack with named fields (`rmp-serde`).
//!
//! It lives here, not in `ircd`, so that the simulator (which must not depend on `ircd`) puts a [`Server`] through
//! exactly the encoding a real handover uses (`World::handover`). `ircd`'s `handover::codec` wraps the whole
//! `HandoverState` (whose main part is the `Server`) with these functions behind its versioned header.
//!
//! Named fields make the blob self-describing: a newer binary decodes an older blob as long as every field it added
//! has `#[serde(default)]`, and ignores fields it no longer has.
//!
//! [`Server`]: crate::server::Server

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Why a value could not be encoded or decoded.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("handover encode failed: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("handover decode failed: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
}

/// `value` as MessagePack, structs as maps keyed by field name.
pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CodecError> {
    Ok(rmp_serde::to_vec_named(value)?)
}

/// The value [`encode`] produced `bytes` from.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    Ok(rmp_serde::from_slice(bytes)?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ircu3_core::ids::SessionId;
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Old {
        a: u64,
        gone: String,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct New {
        a: u64,
        #[serde(default)]
        added: Option<u32>,
    }

    #[test]
    fn named_fields_tolerate_added_and_removed_fields() {
        let bytes = encode(&Old {
            a: 7,
            gone: "x".into(),
        })
        .expect("encode");
        let new: New = decode(&bytes).expect("decode");
        assert_eq!(new, New { a: 7, added: None });
    }

    #[test]
    fn binary_ids_and_non_string_map_keys_round_trip() {
        let mut m = BTreeMap::new();
        m.insert(SessionId(u128::MAX - 5), vec![1u8, 2, 3]);
        m.insert(SessionId(1), Vec::new());
        let back: BTreeMap<SessionId, Vec<u8>> =
            decode(&encode(&m).expect("encode")).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(decode::<New>(&[0xc1, 0x00]).is_err());
    }
}
