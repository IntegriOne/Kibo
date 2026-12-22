//! Staged edits from script.api.HttpRequestResponse.
use super::{http_request::HttpRequest, http_response::HttpResponse};

#[derive(Clone)]
pub struct HttpRequestResponse {
    request: HttpRequest,
    response: Option<HttpResponse>,
    replacement: Option<HttpRequest>,
}
impl HttpRequestResponse {
    pub fn new(request: HttpRequest, response: Option<HttpResponse>) -> Self {
        Self {
            request,
            response,
            replacement: None,
        }
    }
    pub fn request(&self) -> &HttpRequest {
        &self.request
    }
    pub fn response(&self) -> Option<&HttpResponse> {
        self.response.as_ref()
    }
    pub fn has_response(&self) -> bool {
        self.response.is_some()
    }
    pub fn set_request(&mut self, changed: HttpRequest) {
        self.replacement = Some(changed);
    }
    pub fn replacement(&self) -> Option<&HttpRequest> {
        self.replacement.as_ref()
    }
}
