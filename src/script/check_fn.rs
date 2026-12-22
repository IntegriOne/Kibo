//! Local callback contract from script.CheckFn.
use super::api::{http_request_response::HttpRequestResponse, utilities::Utilities};

pub trait CheckFn: Send + Sync {
    fn check(
        &self,
        exchange: &HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<Vec<super::api::issue::Issue>, String>;
}
