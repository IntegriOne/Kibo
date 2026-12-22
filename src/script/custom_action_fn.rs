//! Local callback contract from script.CustomActionFn.
use super::api::{http_request_response::HttpRequestResponse, utilities::Utilities};

pub trait CustomActionFn: Send + Sync {
    fn action(
        &self,
        exchange: &mut HttpRequestResponse,
        utilities: &Utilities,
    ) -> Result<(), String>;
}
