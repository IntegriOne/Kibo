//! Attack options & grep configuration tab (from `intruder.OptionsPanel`).

use crate::intruder::{
    attack_engine::AttackOptions,
    response_grep::{ExtractRule, MatchRule, PayloadGrepRule, ResponseGrep},
};
use serde::{Deserialize, Serialize};

const DEFAULT_GREP: &[&str] = &[
    "error",
    "exception",
    "illegal",
    "invalid",
    "fail",
    "stack",
    "access",
    "directory",
    "file",
    "not found",
    "unknown",
    "SQL",
    "ODBC",
    "syntax",
    "ORA-",
];

/// Attack options panel holding headers, retries, storage, auto-pause, grep, and redirections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionsPanel {
    pub update_content_length: bool,
    pub set_connection_header: bool,
    pub retries_text: String,
    pub retry_pause_text: String,
    pub store_requests: bool,
    pub store_responses: bool,
    pub store_full_payloads: bool,
    pub save_to_project: bool,
    pub baseline_request: bool,
    pub dos_mode: bool,

    pub auto_pause: bool,
    pub pause_on_missing: bool,
    pub pause_expressions: Vec<String>,
    pub pause_regex: bool,
    pub pause_case_sensitive: bool,

    pub flag_matches: bool,
    pub grep_expressions: Vec<String>,
    pub match_regex: bool,
    pub match_case_sensitive: bool,
    pub match_exclude_headers: bool,

    pub extract_enabled: bool,
    pub extracts: Vec<ExtractRule>,
    pub extract_max_text: String,

    pub payload_grep_enabled: bool,
    pub payload_case_sensitive: bool,
    pub payload_exclude_headers: bool,
    pub payload_pre_encoded: bool,

    pub redirects: String,
    pub cookies_in_redirects: bool,

    /// HTTP/1 connection reuse, and whether the attack overrides the project setting.
    pub h1_override: bool,
    pub h1_reuse: bool,
    /// HTTP/2 preference, and whether the attack overrides the project setting.
    pub h2_override: bool,
    pub h2_default: bool,
}

impl Default for OptionsPanel {
    fn default() -> Self {
        Self {
            update_content_length: true,
            set_connection_header: true,
            retries_text: "3".to_string(),
            retry_pause_text: "2000".to_string(),
            store_requests: true,
            store_responses: true,
            store_full_payloads: false,
            save_to_project: false,
            baseline_request: true,
            dos_mode: false,
            auto_pause: false,
            pause_on_missing: false,
            pause_expressions: Vec::new(),
            pause_regex: false,
            pause_case_sensitive: false,
            flag_matches: false,
            grep_expressions: DEFAULT_GREP.iter().map(|s| (*s).to_string()).collect(),
            match_regex: false,
            match_case_sensitive: false,
            match_exclude_headers: true,
            extract_enabled: false,
            extracts: Vec::new(),
            extract_max_text: "100".to_string(),
            payload_grep_enabled: false,
            payload_case_sensitive: false,
            payload_exclude_headers: false,
            payload_pre_encoded: true,
            redirects: "never".to_string(),
            cookies_in_redirects: false,
            h1_override: true,
            h1_reuse: true,
            h2_override: false,
            h2_default: true,
        }
    }
}

impl OptionsPanel {
    /// The non-negative number this pane's retry/pause/limit fields parse to, or `fallback`.
    fn number(text: &str, fallback: u64) -> u64 {
        text.trim().parse::<u64>().unwrap_or(fallback)
    }

    /// The extract capture length as typed (0 = unlimited; default 100).
    pub fn extract_max(&self) -> usize {
        Self::number(&self.extract_max_text, 100) as usize
    }

    /// Whether the attack follows redirections at all (the "Never" choice is the first).
    pub fn follow_redirects(&self) -> bool {
        !self.redirects.eq_ignore_ascii_case("never") && !self.redirects.is_empty()
    }

    /// Which "Follow redirections" choice is picked: 0 never, 1 on-site,
    /// 2 in-scope, 3 always.
    pub fn redirect_index(&self) -> usize {
        match self.redirects.to_ascii_lowercase().as_str() {
            "onsite" | "on-site" | "same-host" => 1,
            "inscope" | "in-scope" => 2,
            "always" => 3,
            _ => 0,
        }
    }

    /// Whether the attack should go over HTTP/2 where the server speaks it: this
    /// attack's own choice when it overrides the project's setting, else the project's.
    pub fn prefers_http2(&self, project_http2_default: Option<bool>) -> bool {
        if self.h2_override {
            self.h2_default
        } else {
            project_http2_default.unwrap_or(true)
        }
    }

    pub fn grep_expressions(&self) -> &[String] {
        &self.grep_expressions
    }

    pub fn to_attack_options(&self) -> AttackOptions {
        AttackOptions {
            baseline_request: self.baseline_request,
            store_requests: self.store_requests,
            store_responses: self.store_responses,
            store_full_payloads: self.store_full_payloads,
            save_to_project: self.save_to_project,
            dos_mode: self.dos_mode,
            retries: Self::number(&self.retries_text, 3) as usize,
            retry_pause_ms: Self::number(&self.retry_pause_text, 2000),
            redirects: self.redirects.clone(),
            cookies_in_redirects: self.cookies_in_redirects,
            keep_alive: if self.h1_override {
                Some(self.h1_reuse)
            } else {
                None
            },
            set_connection_header: self.set_connection_header,
            update_content_length: self.update_content_length,
            auto_pause: self.auto_pause,
            pause_on_missing: self.auto_pause && self.pause_on_missing,
            pause_expressions: self.pause_expressions.clone(),
            pause_regex: self.pause_regex,
            pause_case_sensitive: self.pause_case_sensitive,
        }
    }

    pub fn build_grep(&self) -> ResponseGrep {
        let match_rule = if self.flag_matches {
            MatchRule {
                expressions: self
                    .grep_expressions
                    .iter()
                    .filter(|e| !e.is_empty())
                    .cloned()
                    .collect(),
                regex: self.match_regex,
                case_sensitive: self.match_case_sensitive,
                exclude_headers: self.match_exclude_headers,
            }
        } else {
            MatchRule::default()
        };
        let extracts = if self.extract_enabled {
            let limit = self.extract_max();
            self.extracts
                .iter()
                .map(|x| ExtractRule {
                    max_length: limit,
                    ..x.clone()
                })
                .collect()
        } else {
            Vec::new()
        };
        let payloads = PayloadGrepRule {
            enabled: self.payload_grep_enabled,
            case_sensitive: self.payload_case_sensitive,
            exclude_headers: self.payload_exclude_headers,
            pre_encoded: self.payload_pre_encoded,
        };
        ResponseGrep::new(match_rule, extracts, payloads)
    }

    pub fn reset_save(&mut self) {
        self.save_to_project = false;
    }

    pub fn reset_headers(&mut self) {
        self.update_content_length = true;
        self.set_connection_header = true;
    }

    pub fn reset_errors(&mut self) {
        self.retries_text = "3".to_string();
        self.retry_pause_text = "2000".to_string();
    }

    pub fn reset_results(&mut self) {
        self.store_requests = true;
        self.store_responses = true;
        self.store_full_payloads = false;
        self.baseline_request = true;
        self.dos_mode = false;
    }

    pub fn reset_auto_pause(&mut self) {
        self.auto_pause = false;
        self.pause_on_missing = false;
        self.pause_expressions.clear();
        self.pause_regex = false;
        self.pause_case_sensitive = false;
    }

    pub fn reset_grep_match(&mut self) {
        self.flag_matches = false;
        self.grep_expressions = DEFAULT_GREP.iter().map(|s| (*s).to_string()).collect();
        self.match_regex = false;
        self.match_case_sensitive = false;
        self.match_exclude_headers = true;
    }

    pub fn reset_grep_extract(&mut self) {
        self.extract_enabled = false;
        self.extracts.clear();
        self.extract_max_text = "100".to_string();
    }

    pub fn reset_grep_payloads(&mut self) {
        self.payload_grep_enabled = false;
        self.payload_case_sensitive = false;
        self.payload_exclude_headers = false;
        self.payload_pre_encoded = true;
    }

    pub fn reset_redirects(&mut self) {
        self.redirects = "never".to_string();
        self.cookies_in_redirects = false;
    }

    pub fn reset_h1(&mut self) {
        self.h1_override = true;
        self.h1_reuse = true;
    }

    pub fn reset_h2(&mut self) {
        self.h2_override = false;
        self.h2_default = true;
    }

    /// A one-line summary of what a rule extracts, for the rule table.
    pub fn describe_extract(x: &ExtractRule) -> String {
        if !x.regex.is_empty() {
            return format!("regex: {}", x.regex);
        }
        let start = if x.start_after.is_empty() {
            "from the start".to_owned()
        } else {
            format!("after \"{}\"", x.start_after)
        };
        let end = if x.end_at.is_empty() {
            "to the end of the line".to_owned()
        } else {
            format!("up to \"{}\"", x.end_at)
        };
        format!("{start} {end}")
    }
}
