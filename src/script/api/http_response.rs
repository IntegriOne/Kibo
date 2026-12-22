//! Read-only response snapshot from script.api.HttpResponse.
use super::messages;
use crate::core::{bytes, http_message::HttpMessage};

#[derive(Clone)]
pub struct HttpResponse {
    message: HttpMessage,
}

impl HttpResponse {
    pub fn of(message: Option<&HttpMessage>) -> Self {
        Self {
            message: message.cloned().unwrap_or_default(),
        }
    }
    pub fn status_code(&self) -> u16 {
        self.message.status_code()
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
    pub fn mime_type(&self) -> &'static str {
        self.message.mime_type()
    }
}
