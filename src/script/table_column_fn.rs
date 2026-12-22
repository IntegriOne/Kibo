//! Local callback contract from script.TableColumnFn.
use super::api::{http_request_response::HttpRequestResponse, utilities::Utilities};

pub trait TableColumnFn: Send + Sync {
    fn column(
        &self,
        exchange: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<serde_json::Value, String>;
}
