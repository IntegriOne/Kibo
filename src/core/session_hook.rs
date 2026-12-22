//! Optional session-policy contract from core.SessionHook.
use super::{http_message::HttpMessage, http_service::HttpService};

/// A policy may inspect an exchange and request one refresh. The application
/// owns the retry limit. No network or authentication behavior is defined here.
pub trait SessionHook: Send + Sync {
    fn before_send(&self, tool: &str, service: &HttpService, request: &mut HttpMessage);
    fn after_response(
        &self,
        tool: &str,
        service: &HttpService,
        request: &HttpMessage,
        response: &HttpMessage,
    ) -> bool;
}
