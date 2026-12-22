//! One previously recorded interaction for offline review. No polling or network client.
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};
fn received_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
fn text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interaction {
    #[serde(default, deserialize_with = "text")]
    pub protocol: String,
    #[serde(default, deserialize_with = "text")]
    pub full_id: String,
    #[serde(default, deserialize_with = "text")]
    pub remote_address: String,
    #[serde(default, deserialize_with = "text")]
    pub timestamp: String,
    #[serde(default, deserialize_with = "text")]
    pub raw_request: String,
    #[serde(default, deserialize_with = "text")]
    pub raw_response: String,
    #[serde(default, deserialize_with = "text")]
    pub query_type: String,
    #[serde(default = "received_now")]
    pub received_at: i64,
}
impl Interaction {
    pub fn new(
        protocol: &str,
        full_id: &str,
        remote_address: &str,
        timestamp: &str,
        raw_request: &str,
        raw_response: &str,
        query_type: &str,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            full_id: full_id.into(),
            remote_address: remote_address.into(),
            timestamp: timestamp.into(),
            raw_request: raw_request.into(),
            raw_response: raw_response.into(),
            query_type: query_type.into(),
            received_at: received_now(),
        }
    }
    pub fn is_dns(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("dns")
    }
    pub fn is_http(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("http")
    }
    pub fn is_smtp(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("smtp")
    }
    /// Display a short identifier in an archived report with a shared prefix.
    pub fn nonce(&self, shared_prefix: Option<&str>) -> &str {
        let label = self
            .full_id
            .split_once('.')
            .filter(|(first, _)| !first.is_empty())
            .map_or(self.full_id.as_str(), |(first, _)| first);
        label
            .strip_prefix(shared_prefix.unwrap_or_default())
            .unwrap_or(label)
    }
}
impl fmt::Display for Interaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} from {} -> {}",
            self.protocol.to_uppercase(),
            self.remote_address,
            self.full_id
        )
    }
}
