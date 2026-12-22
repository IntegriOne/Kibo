//! Project keys written by SettingsDialog and MatchReplacePanel.
//! A file never selects a bind address, key or target.
mod rules;
use super::{HttpOptions, Timeouts};
use crate::{
    Project, Result, core::history_filter::ProxyLogging,
    engine::scan_config_store::parse_properties, proxy::proxy_rule::InterceptionSettings,
};
use std::fmt::Write;

const OFF: &str = "proxy.opt.dontLog";
const OUTSIDE: &str = "proxy.logOutOfScope";

pub struct Imported {
    pub rules: Option<crate::proxy::match_replace_rule::MatchRules>,
    pub http: Option<HttpOptions>,
    pub logging: Option<ProxyLogging>,
    pub interception: InterceptionOptions,
    pub loaded: usize,
    pub skipped: usize,
}

/// The original implementation stores only switches here. Keep absent keys separate from false so a
/// partial import never overwrites another option or an ordered rule list.
#[derive(Clone, Default)]
pub struct InterceptionOptions {
    requests: [Option<bool>; 3],
    responses: [Option<bool>; 2],
    websocket: [Option<bool>; 3],
}

impl InterceptionOptions {
    fn switches(&mut self) -> [(&'static str, &mut Option<bool>); 8] {
        let [requests, newlines, request_length] = &mut self.requests;
        let [responses, response_length] = &mut self.responses;
        let [client, server, scope] = &mut self.websocket;
        [
            ("proxy.opt.interceptRequests", requests),
            ("proxy.opt.fixNewlines", newlines),
            ("proxy.opt.clRequests", request_length),
            ("proxy.opt.interceptResponses", responses),
            ("proxy.opt.clResponses", response_length),
            ("proxy.opt.wsClientToServer", client),
            ("proxy.opt.wsServerToClient", server),
            ("proxy.opt.wsInScopeOnly", scope),
        ]
    }

    pub fn sections(&self) -> [bool; 3] {
        [
            self.requests.iter().any(Option::is_some),
            self.responses.iter().any(Option::is_some),
            self.websocket.iter().any(Option::is_some),
        ]
    }

    pub fn apply(&self, options: &mut InterceptionSettings, [request, response, ws]: [bool; 3]) {
        if request {
            options.enabled[0] = self.requests[0].unwrap_or(options.enabled[0]);
            options.fix_newlines = self.requests[1].unwrap_or(options.fix_newlines);
            options.update_length = self.requests[2].unwrap_or(options.update_length);
        }
        if response {
            options.enabled[1] = self.responses[0].unwrap_or(options.enabled[1]);
            options.update_response_length =
                self.responses[1].unwrap_or(options.update_response_length);
        }
        if ws {
            let w = &mut options.websocket_review;
            w.client_to_server = self.websocket[0].unwrap_or(w.client_to_server);
            w.server_to_client = self.websocket[1].unwrap_or(w.server_to_client);
            w.in_scope_only = self.websocket[2].unwrap_or(w.in_scope_only);
        }
    }
}

fn boolean(key: &str, value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("Expected true or false for {key}.").into()),
    }
}

fn switches(h: &mut HttpOptions) -> [(&'static str, &mut bool); 13] {
    [
        ("proxy.opt.http10", &mut h.http10_requests),
        ("proxy.opt.http10Responses", &mut h.http10_responses),
        ("proxy.opt.closeRequests", &mut h.close_requests),
        ("proxy.opt.closeResponses", &mut h.close_responses),
        ("proxy.opt.stripProxyHeaders", &mut h.strip_proxy_headers),
        (
            "proxy.opt.disableWebInterface",
            &mut h.disable_web_interface,
        ),
        ("proxy.opt.suppressErrors", &mut h.suppress_errors),
        ("proxy.opt.removeEncodings", &mut h.filter_accept_encoding),
        ("proxy.opt.stripWsExtensions", &mut h.strip_ws_extensions),
        ("proxy.opt.unpackRequests", &mut h.unpack_requests),
        ("http.unpackGzip", &mut h.unpack_responses),
        ("http.keepAlive", &mut h.keep_alive),
        ("http.streaming.eventStream", &mut h.stream_events),
    ]
}

fn seconds(t: &mut Timeouts) -> [(&'static str, &mut u32); 3] {
    [
        ("timeout.connect", &mut t.connect),
        ("timeout.read", &mut t.normal),
        ("timeout.openEnded", &mut t.open_ended),
    ]
}

/// Start from the current project so a partial legacy export leaves unmentioned
/// values intact. Do not mutate the runtime before the user confirms.
pub fn read(bytes: &[u8], project: &Project) -> Result<Imported> {
    let mut fields = parse_properties(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))?;
    let total = fields.len();
    let rules = rules::take(&mut fields)?;
    let mut interception = InterceptionOptions::default();
    for (key, field) in interception.switches() {
        if let Some(value) = fields.remove(key) {
            *field = Some(boolean(key, &value)?);
        }
    }
    let mut http = project.proxy_http;
    let mut off = project.proxy_logging == ProxyLogging::Off;
    let mut outside = project.proxy_logging != ProxyLogging::InScope;
    let logging_present = fields.contains_key(OFF) || fields.contains_key(OUTSIDE);
    let mut http_present = false;
    for (key, field) in switches(&mut http)
        .into_iter()
        .chain([(OFF, &mut off), (OUTSIDE, &mut outside)])
    {
        if let Some(value) = fields.remove(key) {
            *field = boolean(key, &value)?;
            http_present |= key != OFF && key != OUTSIDE;
        }
    }
    for (key, field) in seconds(&mut http.timeouts) {
        if let Some(value) = fields.remove(key) {
            let value = value.trim();
            *field = if value.is_empty() {
                0
            } else {
                value
                    .parse::<i32>()
                    .map_err(|_| format!("Expected seconds for {key}."))?
                    .max(0) as u32
            };
            http_present = true;
        }
    }
    let loaded = total - fields.len();
    if loaded == 0 {
        return Err("No supported Proxy project settings in this properties file.".into());
    }
    let logging = if off {
        ProxyLogging::Off
    } else if outside {
        ProxyLogging::All
    } else {
        ProxyLogging::InScope
    };
    Ok(Imported {
        rules,
        interception,
        http: http_present.then_some(http),
        logging: logging_present.then_some(logging),
        loaded,
        skipped: fields.len(),
    })
}

/// Names and values are all ASCII and never need property escaping.
pub fn export(project: &Project) -> Result<String> {
    let mut http = project.proxy_http;
    let mut output = String::from("#Kibo project settings\n");
    if let Some(config) = &project.proxy_interception {
        let ws = config.websocket_review;
        let mut options = InterceptionOptions {
            requests: [config.enabled[0], config.fix_newlines, config.update_length].map(Some),
            responses: [config.enabled[1], config.update_response_length].map(Some),
            websocket: [ws.client_to_server, ws.server_to_client, ws.in_scope_only].map(Some),
        };
        for (key, value) in options.switches() {
            if let Some(value) = value {
                writeln!(output, "{key}={value}")?;
            }
        }
    }
    for (key, value) in switches(&mut http) {
        writeln!(output, "{key}={value}")?;
    }
    for (key, value) in seconds(&mut http.timeouts) {
        if *value > i32::MAX as u32 {
            return Err(format!("{key} exceeds the 32-bit signed integer limit.").into());
        }
        writeln!(output, "{key}={value}")?;
    }
    writeln!(
        output,
        "{OFF}={}",
        project.proxy_logging == ProxyLogging::Off
    )?;
    writeln!(
        output,
        "{OUTSIDE}={}",
        project.proxy_logging != ProxyLogging::InScope
    )?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn properties_merge_only_recognized_values_and_round_trip() {
        let mut current = Project::default();
        current.proxy_http.keep_alive = true;
        let partial = read(
            br#"#Kibo project settings
proxy.opt.closeRequests=true
proxy.opt.stripWsExtensions=false
proxy.logOutOfScope=false
timeout.read: 4\
    5
http.unpackGzip=FALSE
proxy.intercept.startup=always
tls.ca.file=some-file
"#,
            &current,
        )
        .unwrap();
        assert_eq!((partial.loaded, partial.skipped), (5, 2));
        let next = partial.http.unwrap();
        assert!(next.keep_alive && next.close_requests);
        assert!(!next.strip_ws_extensions && !next.unpack_responses);
        assert_eq!(next.timeouts.normal, 45);
        assert_eq!(partial.logging, Some(ProxyLogging::InScope));
        current.proxy_http = next;
        for mode in [ProxyLogging::All, ProxyLogging::Off, ProxyLogging::InScope] {
            current.proxy_logging = mode;
            let file = export(&current).unwrap();
            let restored = read(file.as_bytes(), &Project::default()).unwrap();
            assert_eq!(restored.http, Some(next));
            assert_eq!(restored.logging, Some(mode));
            assert_eq!((restored.loaded, restored.skipped), (18, 0));
        }
        for data in [
            "timeout.read=not-seconds",
            "http.keepAlive=yes",
            "proxy.intercept.startup=never",
            "proxy.opt.closeRequests=true\ntimeout.read=9999999999999",
        ] {
            assert!(read(data.as_bytes(), &current).is_err());
        }
    }
}
