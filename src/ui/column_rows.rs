//! The identity and message behind a table row from ui.ColumnRows.
use crate::script::api::http_request_response::HttpRequestResponse;
use std::hash::Hash;

pub trait ColumnRows {
    /// Stable across sorting and filtering, unique to this entry throughout its lifetime.
    type Key: Eq + Hash;
    fn key(&self, model_row: usize) -> Option<Self::Key>;
    fn message(&self, model_row: usize) -> Option<HttpRequestResponse>;
}
