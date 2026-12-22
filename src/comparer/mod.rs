pub mod diff;

use base64::{Engine, prelude::BASE64_STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::Arc;

/// An immutable snapshot shared between the project and any open comparisons.
/// Encode the bytes only at the project file boundary.
#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: usize,
    #[serde(serialize_with = "encode", deserialize_with = "decode")]
    pub data: Arc<[u8]>,
}

fn encode<S: Serializer>(data: &[u8], dest: S) -> Result<S::Ok, S::Error> {
    dest.serialize_str(&BASE64_STANDARD.encode(data))
}

fn decode<'de, D: Deserializer<'de>>(src: D) -> Result<Arc<[u8]>, D::Error> {
    BASE64_STANDARD
        .decode(String::deserialize(src)?)
        .map(Into::into)
        .map_err(serde::de::Error::custom)
}
