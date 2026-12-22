//! Target host/port/TLS row for an Intruder attack (from `intruder.TargetPanel`).

use crate::core::http_service::HttpService;
use serde::{Deserialize, Serialize};

/// Target URL and Host-header update toggle for an attack tab.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetPanel {
    pub url: String,
    pub update_host_header: bool,
    pub locked: bool,
}

impl Default for TargetPanel {
    fn default() -> Self {
        Self {
            url: "http://localhost:80".to_string(),
            update_host_header: true,
            locked: false,
        }
    }
}

impl TargetPanel {
    pub fn set_service(&mut self, svc: &HttpService) {
        let scheme = if svc.is_secure() { "https" } else { "http" };
        let default_port = if svc.is_secure() { 443 } else { 80 };
        self.url = if svc.port() == default_port {
            format!("{scheme}://{}", svc.host())
        } else {
            format!("{scheme}://{}:{}", svc.host(), svc.port())
        };
    }

    pub fn service(&self) -> HttpService {
        self.url
            .trim()
            .parse::<HttpService>()
            .unwrap_or_else(|_| HttpService::new("", 80, false))
    }
}
