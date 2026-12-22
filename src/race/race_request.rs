//! Race request & send options (from `race.RaceRequest`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};
use crate::race::hold::{RequestWriter, StartGate};
use std::sync::Arc;

/// HTTP protocol mode selected for a race request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpMode {
    #[default]
    Http1,
    Http2,
    Http2IgnoreAlpn,
    Auto,
}

/// Per-request send options passed to `Sender` and `BatchSender`.
#[derive(Clone)]
pub struct RaceSendOptions {
    pub mode: HttpMode,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub unpack_gzip: bool,
    pub has_upstream_override: bool,
    pub writer: Option<RequestWriter>,
    pub gate: Option<StartGate>,
}

impl Default for RaceSendOptions {
    fn default() -> Self {
        Self {
            mode: HttpMode::Http1,
            connect_timeout_ms: 10_000,
            read_timeout_ms: 30_000,
            unpack_gzip: true,
            has_upstream_override: false,
            writer: None,
            gate: None,
        }
    }
}

impl std::fmt::Debug for RaceSendOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaceSendOptions")
            .field("mode", &self.mode)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("read_timeout_ms", &self.read_timeout_ms)
            .field("unpack_gzip", &self.unpack_gzip)
            .field("has_upstream_override", &self.has_upstream_override)
            .field("has_writer", &self.writer.is_some())
            .field("has_gate", &self.gate.is_some())
            .finish()
    }
}

/// One request template of a race round.
#[derive(Clone)]
pub struct RaceRequest {
    pub label: String,
    pub service: HttpService,
    pub request: HttpMessage,
    pub options: RaceSendOptions,
}

impl RaceRequest {
    pub fn new(
        label: impl Into<String>,
        service: HttpService,
        request: HttpMessage,
        options: RaceSendOptions,
    ) -> Self {
        Self {
            label: label.into(),
            service,
            request,
            options,
        }
    }
}

/// Optional shared session callback hook for race requests.
pub type SessionHook = Arc<dyn Fn(&HttpService, &mut HttpMessage) + Send + Sync>;
