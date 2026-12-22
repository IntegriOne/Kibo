//! Local callback contract from script.FilterFn.
use super::api::{http_request_response::HttpRequestResponse, utilities::Utilities};

pub trait FilterFn: Send + Sync {
    fn matches(
        &self,
        exchange: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<bool, String>;
}
