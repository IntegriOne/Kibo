//! Project-wide and per-tab Repeater settings (from `RepeaterSettingsPanel` and `RepeaterTool`).

use crate::core::http_mode::HttpMode;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Default streaming idle timeout in seconds (10 minutes; 0 = never close).
pub const DEFAULT_STREAM_TIMEOUT_SECS: u32 = 600;

/// Redirect-following policy for Repeater HTTP requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FollowRedirects {
    #[default]
    Never,
    #[serde(alias = "on-site", alias = "same-host")]
    OnSite,
    #[serde(alias = "in-scope")]
    InScope,
    Always,
}

impl FollowRedirects {
    pub const ALL: [Self; 4] = [Self::Never, Self::OnSite, Self::InScope, Self::Always];

    /// Display label matching `RepeaterSettingsPanel`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Never => "Never",
            Self::OnSite => "On-site only",
            Self::InScope => "In-scope only",
            Self::Always => "Always",
        }
    }

    /// Key string used by `http_client` and legacy settings files.
    pub fn policy_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnSite => "onsite",
            Self::InScope => "inscope",
            Self::Always => "always",
        }
    }

    /// Parse a saved redirect policy string (case-insensitive).
    pub fn from_policy_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "onsite" | "on-site" | "same-host" => Self::OnSite,
            "inscope" | "in-scope" => Self::InScope,
            "always" => Self::Always,
            _ => Self::Never,
        }
    }
}

impl fmt::Display for FollowRedirects {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How a grouped Repeater tab dispatches when Send is pressed (from `RepeaterTool.SendMode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendMode {
    #[default]
    Current,
    SequenceSingle,
    SequenceSeparate,
    Parallel,
}

impl SendMode {
    pub const ALL: [Self; 4] = [
        Self::Current,
        Self::SequenceSingle,
        Self::SequenceSeparate,
        Self::Parallel,
    ];

    /// Title of the parallel synchronization mechanism for a given HTTP protocol mode.
    pub fn parallel_title(mode: HttpMode) -> &'static str {
        match mode {
            HttpMode::Http1 => "last-byte sync",
            HttpMode::Http2 | HttpMode::Http2IgnoreAlpn => "single-packet attack",
            HttpMode::Auto => "start together",
        }
    }

    /// Full menu label matching `RepeaterTool`.
    pub fn menu_label(self, mode: HttpMode) -> String {
        match self {
            Self::Current => "Send (current tab)".to_owned(),
            Self::SequenceSingle => "Send group in sequence (single connection)".to_owned(),
            Self::SequenceSeparate => "Send group in sequence (separate connections)".to_owned(),
            Self::Parallel => format!("Send group in parallel ({})", Self::parallel_title(mode)),
        }
    }

    /// Compact Send button caption when the active tab belongs to a group.
    pub fn button_label(self) -> &'static str {
        match self {
            Self::Current => "Send",
            Self::SequenceSingle => "Send group (1 conn)",
            Self::SequenceSeparate => "Send group (seq)",
            Self::Parallel => "Send group (parallel)",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_stream_timeout() -> u32 {
    DEFAULT_STREAM_TIMEOUT_SECS
}

/// Project-wide default Repeater settings matching all 11 options in `RepeaterSettingsPanel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepeaterSettings {
    /// Reuse HTTP/1.1 keep-alive connections between sends (`repeater.h1Reuse`, default false).
    pub h1_reuse: bool,
    /// Reuse HTTP/2 connections between sends (`repeater.h2Reuse`, default true).
    #[serde(default = "default_true")]
    pub h2_reuse: bool,
    /// Override ALPN to attempt HTTP/2 even without ALPN `h2` (`repeater.alpnOverride`, default false).
    pub alpn_override: bool,
    /// Automatically update `Content-Length` header before sending (`repeater.updateContentLength`, default true).
    #[serde(default = "default_true")]
    pub update_content_length: bool,
    /// Automatically decompress gzip, deflate, and Brotli responses (`repeater.unpack`, default true).
    #[serde(default = "default_true")]
    pub unpack: bool,
    /// Normalise HTTP/1 header line endings to CRLF before sending (`repeater.normaliseLineEndings`, default true).
    #[serde(default = "default_true")]
    pub normalise_line_endings: bool,
    /// Strip HTTP/1 `Connection` header when sending over HTTP/2 (`repeater.stripConnection`, default true).
    #[serde(default = "default_true")]
    pub strip_connection: bool,
    /// Redirection-following policy (`repeater.follow`, default Never).
    pub follow_redirects: FollowRedirects,
    /// Carry cookies across followed redirects (`repeater.redirectCookies`, default false).
    pub redirect_cookies: bool,
    /// Follow HTTP <-> HTTPS scheme changes during redirects (`repeater.redirectProtocol`, default false).
    pub redirect_protocol: bool,
    /// Close idle streaming responses after N seconds (`repeater.streamTimeout`, default 600; 0 = never).
    #[serde(default = "default_stream_timeout")]
    pub stream_timeout_secs: u32,
}

impl Default for RepeaterSettings {
    fn default() -> Self {
        Self {
            h1_reuse: false,
            h2_reuse: true,
            alpn_override: false,
            update_content_length: true,
            unpack: true,
            normalise_line_endings: true,
            strip_connection: true,
            follow_redirects: FollowRedirects::Never,
            redirect_cookies: false,
            redirect_protocol: false,
            stream_timeout_secs: DEFAULT_STREAM_TIMEOUT_SECS,
        }
    }
}

impl RepeaterSettings {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Optional per-tab overrides for Repeater settings (`None` inherits project default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepeaterTabOverrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h1_reuse: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_reuse: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn_override: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_content_length: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpack: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalise_line_endings: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strip_connection: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_redirects: Option<FollowRedirects>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_cookies: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_protocol: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_timeout_secs: Option<u32>,
}

impl RepeaterTabOverrides {
    /// Merge tab overrides on top of the global project settings.
    pub fn resolve(&self, global: &RepeaterSettings) -> RepeaterSettings {
        RepeaterSettings {
            h1_reuse: self.h1_reuse.unwrap_or(global.h1_reuse),
            h2_reuse: self.h2_reuse.unwrap_or(global.h2_reuse),
            alpn_override: self.alpn_override.unwrap_or(global.alpn_override),
            update_content_length: self
                .update_content_length
                .unwrap_or(global.update_content_length),
            unpack: self.unpack.unwrap_or(global.unpack),
            normalise_line_endings: self
                .normalise_line_endings
                .unwrap_or(global.normalise_line_endings),
            strip_connection: self.strip_connection.unwrap_or(global.strip_connection),
            follow_redirects: self.follow_redirects.unwrap_or(global.follow_redirects),
            redirect_cookies: self.redirect_cookies.unwrap_or(global.redirect_cookies),
            redirect_protocol: self.redirect_protocol.unwrap_or(global.redirect_protocol),
            stream_timeout_secs: self
                .stream_timeout_secs
                .unwrap_or(global.stream_timeout_secs),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn override_count(&self) -> usize {
        usize::from(self.h1_reuse.is_some())
            + usize::from(self.h2_reuse.is_some())
            + usize::from(self.alpn_override.is_some())
            + usize::from(self.update_content_length.is_some())
            + usize::from(self.unpack.is_some())
            + usize::from(self.normalise_line_endings.is_some())
            + usize::from(self.strip_connection.is_some())
            + usize::from(self.follow_redirects.is_some())
            + usize::from(self.redirect_cookies.is_some())
            + usize::from(self.redirect_protocol.is_some())
            + usize::from(self.stream_timeout_secs.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeater_settings_defaults_match_rust_panel() {
        let s = RepeaterSettings::default();
        assert!(!s.h1_reuse);
        assert!(s.h2_reuse);
        assert!(!s.alpn_override);
        assert!(s.update_content_length);
        assert!(s.unpack);
        assert!(s.normalise_line_endings);
        assert!(s.strip_connection);
        assert_eq!(s.follow_redirects, FollowRedirects::Never);
        assert!(!s.redirect_cookies);
        assert!(!s.redirect_protocol);
        assert_eq!(s.stream_timeout_secs, 600);
    }

    #[test]
    fn tab_overrides_resolve_and_deserialize_from_empty_json() {
        let global = RepeaterSettings::default();
        let mut ov: RepeaterTabOverrides = serde_json::from_str("{}").expect("empty overrides");
        assert!(ov.is_empty());
        assert_eq!(ov.resolve(&global), global);

        ov.follow_redirects = Some(FollowRedirects::InScope);
        ov.h1_reuse = Some(true);
        ov.stream_timeout_secs = Some(0);
        assert_eq!(ov.override_count(), 3);
        let eff = ov.resolve(&global);
        assert_eq!(eff.follow_redirects, FollowRedirects::InScope);
        assert!(eff.h1_reuse);
        assert_eq!(eff.stream_timeout_secs, 0);
        assert!(eff.update_content_length);

        ov.clear();
        assert!(ov.is_empty());
    }

    #[test]
    fn parallel_title_matches_http_mode() {
        assert_eq!(SendMode::parallel_title(HttpMode::Http1), "last-byte sync");
        assert_eq!(
            SendMode::parallel_title(HttpMode::Http2),
            "single-packet attack"
        );
        assert_eq!(
            SendMode::parallel_title(HttpMode::Http2IgnoreAlpn),
            "single-packet attack"
        );
        assert_eq!(SendMode::parallel_title(HttpMode::Auto), "start together");
    }
}
