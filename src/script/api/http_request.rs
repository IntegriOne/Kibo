//! Immutable local request view from script.api.HttpRequest.
use super::messages;
use crate::core::{bytes, http_message::HttpMessage, http_service::HttpService, param::Param};

#[derive(Clone)]
pub struct HttpRequest {
    service: Option<HttpService>,
    message: HttpMessage,
}
impl HttpRequest {
    pub fn of(service: Option<&HttpService>, message: Option<&HttpMessage>) -> Self {
        Self {
            service: service.cloned(),
            message: message.cloned().unwrap_or_default(),
        }
    }
    pub fn message(&self) -> HttpMessage {
        self.message.clone()
    }
    pub fn service(&self) -> Option<&HttpService> {
        self.service.as_ref()
    }
    pub fn method(&self) -> String {
        self.message.method()
    }
    pub fn path(&self) -> String {
        self.message.path()
    }
    pub fn query(&self) -> String {
        self.message.query()
    }
    pub fn url(&self) -> String {
        let target = self.message.request_target();
        if target.starts_with("http://") || target.starts_with("https://") {
            return target;
        }
        self.service().map(HttpService::url).unwrap_or_default() + &target
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.message.header(name)
    }
    pub fn headers(&self) -> Vec<String> {
        messages::headers(&self.message)
    }
    pub fn body(&self) -> &[u8] {
        self.message.body()
    }
    pub fn body_text(&self) -> String {
        messages::body_text(&self.message)
    }
    pub fn text(&self) -> String {
        bytes::latin1(self.message.raw())
    }
    pub fn parameters(&self) -> Vec<Param> {
        self.message.parameters()
    }
    fn edit(&self, change: impl FnOnce(&mut HttpMessage)) -> Self {
        let mut copy = self.clone();
        change(&mut copy.message);
        copy
    }
    #[must_use]
    pub fn with_header(&self, name: &str, value: &str) -> Self {
        self.edit(|m| m.set_header(name, value))
    }
    #[must_use]
    pub fn with_removed_header(&self, name: &str) -> Self {
        self.edit(|m| m.remove_header(name))
    }
    #[must_use]
    pub fn with_body(&self, body: &[u8]) -> Self {
        self.edit(|m| {
            m.set_body(body);
            m.update_content_length();
        })
    }
    #[must_use]
    pub fn with_body_text(&self, text: &str) -> Self {
        self.with_body(&messages::encode_body(&self.message, text))
    }
    #[must_use]
    pub fn with_method(&self, method: &str) -> Self {
        self.edit(|m| m.set_method(method))
    }
    #[must_use]
    pub fn with_path(&self, path: &str) -> Self {
        let query = self.query();
        self.edit(|m| {
            if path.contains('?') || query.is_empty() {
                m.set_request_target(path)
            } else {
                m.set_request_target(&format!("{path}?{query}"))
            }
        })
    }
}
