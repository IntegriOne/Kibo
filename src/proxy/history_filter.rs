//! History and site map view filters from proxy.HistoryFilter.
use crate::{
    core::{Result, bytes, log_entry::LogEntry, scope_rules::Scope, settings::Settings},
    script::{
        api::{
            http_request::HttpRequest, http_request_response::HttpRequestResponse,
            http_response::HttpResponse, utilities::Utilities,
        },
        enabled_scripts::{EnabledScripts, pin},
        filter_fn::FilterFn,
        filter_run::{self, Outcome},
        script_kind::ScriptKind,
    },
};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::{fmt::Write, sync::Arc};

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

pub const MIME: [&str; 8] = [
    "HTML",
    "script",
    "XML",
    "JSON",
    "CSS",
    "images",
    "other text",
    "other binary",
];
const LABELS: [&str; 8] = [
    "HTML",
    "script",
    "XML",
    "JSON",
    "CSS",
    "image",
    "other text",
    "general binary",
];
const STATUS: [&str; 4] = ["2xx", "3xx", "4xx", "5xx"];
pub const DEFAULT_SCRIPT: &str = "return true;";

pub trait FilterCompiler {
    fn compile_filter(&self, source: &str) -> Option<Arc<dyn FilterFn>>;
}

#[derive(Clone, Default)]
enum Script {
    #[default]
    Inactive,
    Trusted(String),
    Ready(String, Arc<dyn FilterFn>),
    TimedOut(String),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryFilter {
    pub in_scope_only: bool,
    pub hide_without_responses: bool,
    pub hide_not_found: bool,
    pub parameterised_only: bool,
    pub show_mime: [bool; 8],
    pub show_status: [bool; 4],
    pub ext_show_only_on: bool,
    pub ext_hide_on: bool,
    pub ext_show_only: String,
    pub ext_hide: String,
    pub notes_only: bool,
    pub highlighted_only: bool,
    pub hide_empty_folders: bool,
    pub url_search: String,
    pub search_term: String,
    pub search_regex: bool,
    pub search_case_sensitive: bool,
    pub search_negative: bool,
    pub script_mode: bool,
    pub script: String,
    #[serde(skip)]
    runtime: Script,
    #[serde(skip)]
    pattern: Option<(String, bool, Option<Regex>)>,
    #[serde(skip)]
    script_error: Option<String>,
}

impl Default for HistoryFilter {
    fn default() -> Self {
        Self {
            in_scope_only: false,
            hide_without_responses: false,
            hide_not_found: false,
            parameterised_only: false,
            show_mime: [true; 8],
            show_status: [true; 4],
            ext_show_only_on: false,
            ext_hide_on: false,
            ext_show_only: "asp,aspx,jsp,php".into(),
            ext_hide: "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg".into(),
            notes_only: false,
            highlighted_only: false,
            hide_empty_folders: false,
            url_search: String::new(),
            search_term: String::new(),
            search_regex: false,
            search_case_sensitive: false,
            search_negative: false,
            script_mode: false,
            script: DEFAULT_SCRIPT.into(),
            runtime: Script::Inactive,
            pattern: None,
            script_error: None,
        }
    }
}

fn extensions(list: &str) -> impl Iterator<Item = &str> {
    list.split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(|s| s.strip_prefix('.').unwrap_or(s))
        .filter(|s| !s.is_empty())
}

fn join(words: &[&str]) -> String {
    match words.split_last() {
        None => String::new(),
        Some((last, [])) => last.to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

fn quote(text: &str) -> String {
    let mut result = String::from("\"");
    for ch in text.chars() {
        match ch {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(result, "\\u{:04x}", u32::from(c));
            }
            c => result.push(c),
        }
    }
    result.push('"');
    result
}

impl HistoryFilter {
    pub fn everything() -> Self {
        Self::default()
    }
    pub fn proxy_defaults() -> Self {
        let mut f = Self {
            ext_hide_on: true,
            ..Self::default()
        };
        f.show_mime[4..=5].fill(false);
        f
    }
    pub fn site_map_defaults() -> Self {
        let mut f = Self {
            hide_not_found: true,
            hide_empty_folders: true,
            ..Self::default()
        };
        f.show_mime[4..=5].fill(false);
        f.show_mime[7] = false;
        f.show_status[2] = false;
        f
    }
    fn only_ext(&self) -> bool {
        self.ext_show_only_on && !self.ext_show_only.trim().is_empty()
    }
    fn hide_ext(&self) -> bool {
        self.ext_hide_on && !self.ext_hide.trim().is_empty()
    }

    pub fn matches(
        &mut self,
        entry: &LogEntry,
        scope: Option<&Scope>,
        compiler: Option<&dyn FilterCompiler>,
    ) -> bool {
        if !self.url_search.trim().is_empty()
            && !entry
                .url()
                .to_lowercase()
                .contains(&self.url_search.to_lowercase())
        {
            return false;
        }
        if self.script_mode {
            return self.script_matches(entry, compiler);
        }
        if self.in_scope_only && !scope.is_some_and(|s| s.contains_entry(entry)) {
            return false;
        }
        let req = entry.request_info();
        let resp = entry.response_info();
        if (self.hide_without_responses && !entry.has_response())
            || (self.hide_not_found && resp.status == 404)
            || (self.parameterised_only && !req.has_parameters)
            || (self.notes_only && entry.meta.notes.trim().is_empty())
            || (self.highlighted_only && entry.meta.highlight.trim().is_empty())
        {
            return false;
        }
        if (200..600).contains(&resp.status)
            && !self.show_status[usize::from(resp.status / 100 - 2)]
        {
            return false;
        }
        if entry.has_response()
            && MIME
                .iter()
                .zip(self.show_mime)
                .any(|(&m, show)| !show && m == resp.mime)
        {
            return false;
        }
        let includes =
            |list: &str| extensions(list).any(|s| s.eq_ignore_ascii_case(&req.extension));
        if (self.only_ext() && !includes(&self.ext_show_only))
            || (self.hide_ext() && includes(&self.ext_hide))
        {
            return false;
        }
        self.search_term.trim().is_empty() || self.full_text(entry) != self.search_negative
    }

    fn full_text(&mut self, entry: &LogEntry) -> bool {
        let mut text = String::new();
        if let Ok(Some(request)) = entry.request() {
            text.push_str(&bytes::latin1(request.raw()));
        }
        text.push('\n');
        if let Ok(Some(response)) = entry.response() {
            text.push_str(&bytes::latin1(response.raw()));
        }
        if !self.search_regex {
            return if self.search_case_sensitive {
                text.contains(&self.search_term)
            } else if text.is_ascii() && self.search_term.is_ascii() {
                contains_ascii_ci(text.as_bytes(), self.search_term.as_bytes())
            } else {
                text.to_lowercase()
                    .contains(&self.search_term.to_lowercase())
            };
        }
        if !self.pattern.as_ref().is_some_and(|(term, case, _)| {
            term == &self.search_term && *case == self.search_case_sensitive
        }) {
            let regex = RegexBuilder::new(&self.search_term)
                .case_insensitive(!self.search_case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
                .ok();
            self.pattern = Some((self.search_term.clone(), self.search_case_sensitive, regex));
        }
        self.pattern
            .as_ref()
            .and_then(|(_, _, re)| re.as_ref())
            .is_some_and(|re| re.is_match(&text))
    }
    pub fn is_everything(&self) -> bool {
        !self.in_scope_only
            && !self.hide_without_responses
            && !self.hide_not_found
            && !self.parameterised_only
            && !self.notes_only
            && !self.highlighted_only
            && self.show_mime == [true; 8]
            && self.show_status == [true; 4]
            && !self.only_ext()
            && !self.hide_ext()
            && self.search_term.trim().is_empty()
    }
    pub fn show_all(&mut self) {
        self.in_scope_only = false;
        self.hide_without_responses = false;
        self.hide_not_found = false;
        self.parameterised_only = false;
        self.notes_only = false;
        self.highlighted_only = false;
        self.show_mime.fill(true);
        self.show_status.fill(true);
        self.ext_show_only_on = false;
        self.ext_hide_on = false;
        self.search_term.clear();
        self.pattern = None;
        self.script_error = None;
        self.hide_empty_folders = false;
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.script_mode {
            if let Some(err) = &self.script_error {
                return Err(err.clone());
            }
            return Ok(());
        }
        if self.search_regex && !self.search_term.trim().is_empty() {
            RegexBuilder::new(&self.search_term)
                .case_insensitive(!self.search_case_sensitive)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
                .map_err(|e| format!("invalid regex: {e}"))?;
        }
        Ok(())
    }

    pub fn error(&self) -> Option<String> {
        self.validate().err()
    }

    /// Separate stored filter criteria from the matching index list while preserving hidden entries.
    pub fn filter_indices(
        &mut self,
        entries: &[LogEntry],
        scope: Option<&Scope>,
        compiler: Option<&dyn FilterCompiler>,
    ) -> std::result::Result<Vec<usize>, String> {
        self.validate()?;
        Ok(entries
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| self.matches(entry, scope, compiler).then_some(idx))
            .collect())
    }
    pub fn summary(&self) -> String {
        if self.script_mode {
            return "Script mode".into();
        }
        let mut parts = Vec::new();
        let items: Vec<_> = [
            (self.in_scope_only, "out of scope"),
            (self.hide_not_found, "not found"),
            (self.hide_without_responses, "unanswered"),
            (self.parameterised_only, "unparameterised"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        if !items.is_empty() {
            parts.push(format!("hiding {} items", join(&items)));
        }
        let hidden: Vec<_> = LABELS
            .into_iter()
            .zip(self.show_mime)
            .filter_map(|(s, on)| (!on).then_some(s))
            .collect();
        if hidden.len() == 8 {
            parts.push("hiding all content types".into());
        } else if !hidden.is_empty() {
            parts.push(format!("hiding {} content", join(&hidden)));
        }
        let codes: Vec<_> = STATUS
            .into_iter()
            .zip(self.show_status)
            .filter_map(|(s, on)| (!on).then_some(s))
            .collect();
        if !codes.is_empty() {
            parts.push(format!("hiding {} responses", join(&codes)));
        }
        if self.only_ext() {
            parts.push(format!(
                "showing only {} extensions",
                self.ext_show_only.replace(',', ", ")
            ));
        }
        if self.hide_ext() {
            parts.push("hiding specific extensions".into());
        }
        if self.notes_only {
            parts.push("showing only items with notes".into());
        }
        if self.highlighted_only {
            parts.push("showing only highlighted items".into());
        }
        if !self.search_term.trim().is_empty() {
            let verb = if self.search_negative {
                "hiding"
            } else {
                "showing only"
            };
            parts.push(format!("{verb} items matching \"{}\"", self.search_term));
        }
        if self.hide_empty_folders {
            parts.push("hiding empty folders".into());
        }
        if parts.is_empty() {
            return "Showing all items".into();
        }
        let mut summary = parts.join("; ");
        summary[..1].make_ascii_uppercase();
        summary
    }

    fn pin_name(&self) -> String {
        format!("Applied filter {}", &pin(&self.script)[..16])
    }
    pub fn copy_from_project(&mut self, other: &Self, user: &Settings) -> bool {
        self.clone_from(other);
        self.runtime = Script::Inactive;
        self.pattern = None;
        self.script_error = None;
        if !self.script_mode {
            return true;
        }
        if !EnabledScripts::new(user, ScriptKind::Filter).is_enabled(&self.pin_name(), &self.script)
        {
            return false;
        }
        self.runtime = Script::Trusted(self.script.clone());
        true
    }
    pub fn pin_script(&self, user: &Settings) -> Result<()> {
        let source = match &self.runtime {
            Script::Ready(source, _) | Script::Trusted(source) | Script::TimedOut(source) => source,
            Script::Inactive => return Ok(()),
        };
        if !self.script_mode || source != &self.script {
            return Ok(());
        }
        let mut pins = EnabledScripts::new(user, ScriptKind::Filter);
        let name = self.pin_name();
        if !pins.is_enabled(&name, source) {
            pins.enable(&name, source)?;
        }
        Ok(())
    }
    pub fn apply_script(&mut self, compiler: &dyn FilterCompiler) -> bool {
        match compiler.compile_filter(&self.script) {
            None => {
                self.runtime = Script::Inactive;
                self.script_error = Some("script compilation failed".into());
                false
            }
            Some(filter) => {
                self.runtime = Script::Ready(self.script.clone(), filter);
                self.script_error = None;
                true
            }
        }
    }
    fn script_matches(&mut self, entry: &LogEntry, compiler: Option<&dyn FilterCompiler>) -> bool {
        if let Script::Trusted(source) = &self.runtime {
            if source != &self.script {
                return true;
            }
            if let Some(compiler) = compiler {
                self.apply_script(compiler);
            }
        }
        let filter = match &self.runtime {
            Script::Ready(source, filter) if source == &self.script => Arc::clone(filter),
            Script::TimedOut(source) if source == &self.script => return false,
            _ => return true,
        };
        let Ok(Some(req)) = entry.request() else {
            return false;
        };
        let Ok(response) = entry.response() else {
            return false;
        };
        let exchange = HttpRequestResponse::new(
            HttpRequest::of(Some(&entry.meta.service), Some(&req)),
            response.as_deref().map(|r| HttpResponse::of(Some(r))),
        );
        match filter_run::matches(filter, exchange, Utilities::new(|_| {})) {
            Outcome::Shown => true,
            Outcome::Hidden => false,
            Outcome::Timeout => {
                self.runtime = Script::TimedOut(self.script.clone());
                self.script_error = Some("history filter script timed out".into());
                false
            }
        }
    }

    /// Export the legacy library's filter syntax as editable source text.
    pub fn to_script(&self) -> String {
        let mut code = String::from(
            "// Converted from the filter settings.\nHttpRequest request = requestResponse.request();\nHttpResponse response = requestResponse.hasResponse() ? requestResponse.response() : null;\n",
        );
        for (on, label) in [
            (self.in_scope_only, "Show only in-scope items"),
            (self.notes_only, "Show only items with notes"),
            (self.highlighted_only, "Show only highlighted items"),
        ] {
            if on {
                let _ = writeln!(
                    code,
                    "// \"{label}\" cannot be written as a script; it is not applied here."
                );
            }
        }
        if self.hide_without_responses {
            code.push_str("if (response == null) return false;\n");
        }
        if self.parameterised_only {
            code.push_str("if (request.parameters().isEmpty()) return false;\n");
        }
        if self.hide_not_found || self.show_status.contains(&false) {
            code.push_str("int status = response == null ? 0 : response.statusCode();\n");
            if self.hide_not_found {
                code.push_str("if (status == 404) return false;\n");
            }
            for (i, on) in self.show_status.into_iter().enumerate() {
                let start = 200 + i * 100;
                if !on {
                    let _ = writeln!(
                        code,
                        "if (status >= {start} && status < {}) return false;",
                        start + 100
                    );
                }
            }
        }
        let hidden: Vec<_> = MIME
            .into_iter()
            .zip(self.show_mime)
            .filter_map(|(mime, on)| (!on).then(|| quote(mime)))
            .collect();
        if !hidden.is_empty() {
            let _ = writeln!(
                code,
                "if (response != null && Set.of({}).contains(response.mimeType())) return false;",
                hidden.join(", ")
            );
        }
        if self.only_ext() || self.hide_ext() {
            code.push_str("String path = request.path();\nint slash = path.lastIndexOf('/'), dot = path.lastIndexOf('.');\nString extension = dot > slash ? path.substring(dot + 1).toLowerCase() : \"\";\n");
            for (on, list, negate) in [
                (self.only_ext(), &self.ext_show_only, "!"),
                (self.hide_ext(), &self.ext_hide, ""),
            ] {
                if on {
                    let values = extensions(list)
                        .map(|s| quote(&s.to_lowercase()))
                        .collect::<Vec<_>>();
                    let _ = writeln!(
                        code,
                        "if ({negate}Set.of({}).contains(extension)) return false;",
                        values.join(", ")
                    );
                }
            }
        }
        if !self.search_term.trim().is_empty() {
            code.push_str("String text = request.text() + \"\\n\" + (response == null ? \"\" : response.text());\n");
            let literal = quote(&self.search_term);
            let test = if self.search_regex {
                let flags = if self.search_case_sensitive {
                    ""
                } else {
                    ", java.util.regex.Pattern.CASE_INSENSITIVE"
                };
                format!("java.util.regex.Pattern.compile({literal}{flags}).matcher(text).find()")
            } else if self.search_case_sensitive {
                format!("text.contains({literal})")
            } else {
                format!(
                    "text.toLowerCase().contains({})",
                    quote(&self.search_term.to_lowercase())
                )
            };
            let _ = writeln!(code, "boolean found = {test};");
            code.push_str(if self.search_negative {
                "if (found) return false;\n"
            } else {
                "if (!found) return false;\n"
            });
        }
        code.push_str("return true;\n");
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        http_message::HttpMessage,
        http_service::HttpService,
        settings::{Preferences, Settings},
    };
    use std::time::{Duration, Instant};

    fn entry(path: &str, status: i32, content_type: &str) -> LogEntry {
        let svc = HttpService::new("example.invalid", 443, true);
        let req = HttpMessage::new(
            format!("GET {path} HTTP/1.1\r\nHost: example.invalid\r\n\r\n").into_bytes(),
        );
        let mut e = LogEntry::new("proxy", svc, Some(req));
        if status > 0 {
            e.set_response(Some(HttpMessage::new(
                format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\n\r\n<body>ok</body>"
                )
                .into_bytes(),
            )));
        }
        e
    }

    struct TestCompiler;
    impl FilterCompiler for TestCompiler {
        fn compile_filter(&self, source: &str) -> Option<Arc<dyn FilterFn>> {
            match source.trim() {
                "return status == 200;" => {
                    struct Status200;
                    impl FilterFn for Status200 {
                        fn matches(
                            &self,
                            exchange: &HttpRequestResponse,
                            _: &Utilities,
                        ) -> std::result::Result<bool, String> {
                            Ok(exchange.response().is_some_and(|r| r.status_code() == 200))
                        }
                    }
                    Some(Arc::new(Status200))
                }
                "while (true) { }" => {
                    struct ForeverLoop;
                    impl FilterFn for ForeverLoop {
                        fn matches(
                            &self,
                            _: &HttpRequestResponse,
                            utilities: &Utilities,
                        ) -> std::result::Result<bool, String> {
                            while !utilities.is_cancelled() {
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            Ok(false)
                        }
                    }
                    Some(Arc::new(ForeverLoop))
                }
                "throw" => {
                    struct Throwing;
                    impl FilterFn for Throwing {
                        fn matches(
                            &self,
                            _: &HttpRequestResponse,
                            _: &Utilities,
                        ) -> std::result::Result<bool, String> {
                            Err("boom".into())
                        }
                    }
                    Some(Arc::new(Throwing))
                }
                _ => None,
            }
        }
    }

    #[test]
    fn status_4xx_filter_hides_200_and_show_all_restores_without_mutating_entries() {
        let rows = [
            entry("/a", 200, "text/html"),
            entry("/b", 404, "text/html"),
            entry("/c", 200, "text/html"),
        ];
        let mut filter = HistoryFilter::everything();
        filter.show_status = [false, false, true, false];
        assert_eq!(filter.filter_indices(&rows, None, None).unwrap(), [1]);
        filter.show_all();
        assert_eq!(filter.filter_indices(&rows, None, None).unwrap(), [0, 1, 2]);
        assert_eq!(rows.len(), 3);
    }

    #[test]
    fn invalid_regex_and_stale_cache_report_errors_and_ignore_old_terms() {
        let rows = [entry("/a", 200, "text/html")];
        let mut filter = HistoryFilter::everything();
        filter.search_regex = true;
        filter.search_term = "GET /a".into();
        assert_eq!(filter.filter_indices(&rows, None, None).unwrap(), [0]);

        filter.search_term = "[".into();
        let err = filter.filter_indices(&rows, None, None).unwrap_err();
        assert!(err.contains("invalid regex"));

        filter.show_all();
        assert!(filter.error().is_none());
        assert_eq!(filter.filter_indices(&rows, None, None).unwrap(), [0]);
    }

    #[test]
    fn defaults_scope_extensions_and_trust_follow_history_filter_contract() {
        let proxy = HistoryFilter::proxy_defaults();
        assert_eq!(
            proxy.summary(),
            "Hiding CSS and image content; hiding specific extensions"
        );
        let mut sm = HistoryFilter::site_map_defaults();
        assert_eq!(
            sm.summary(),
            "Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders"
        );
        assert!(!sm.matches(&entry("/missing", 404, "text/html"), None, None));
        assert!(!sm.matches(&entry("/style.css", 200, "text/css"), None, None));
        assert!(sm.matches(&entry("/", 200, "text/html"), None, None));

        // Scope + trust pin checks
        let settings = Settings::new(Preferences::default());
        let mut src = HistoryFilter::everything();
        src.script_mode = true;
        src.script = "return status == 200;".into();
        assert!(src.apply_script(&TestCompiler));
        let mut restored = HistoryFilter::default();
        assert!(!restored.copy_from_project(&src, &settings));
        src.pin_script(&settings).unwrap();
        assert!(restored.copy_from_project(&src, &settings));
        assert!(restored.matches(&entry("/ok", 200, "text/html"), None, Some(&TestCompiler)));
        assert!(!restored.matches(&entry("/bad", 404, "text/html"), None, Some(&TestCompiler)));

        // Compile failure reports error cleanly
        let mut bad = HistoryFilter::everything();
        bad.script_mode = true;
        bad.script = "invalid filter".into();
        assert!(!bad.apply_script(&TestCompiler));
        assert!(bad.error().is_some());

        // Throwing script hides rows rather than exposing them
        let mut throws = HistoryFilter::everything();
        throws.script_mode = true;
        throws.script = "throw".into();
        assert!(throws.apply_script(&TestCompiler));
        assert!(!throws.matches(&entry("/ok", 200, "text/html"), None, None));
    }

    #[test]
    fn timed_out_script_returns_promptly_and_hides_rows_until_reapplied() {
        // Rust counterpart of HistoryFilterScriptTimeoutTest
        let mut filter = HistoryFilter::everything();
        filter.script_mode = true;
        filter.script = "while (true) { }".into();
        assert!(filter.apply_script(&TestCompiler));
        let row = entry("/", 200, "text/html");
        let start = Instant::now();
        assert!(!filter.matches(&row, None, None));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(filter.error().is_some_and(|e| e.contains("timed out")));
        assert!(!filter.matches(&row, None, None));

        // Changing and re-applying a valid script clears the timeout state.
        filter.script = "return status == 200;".into();
        assert!(filter.apply_script(&TestCompiler));
        assert!(filter.error().is_none());
        assert!(filter.matches(&row, None, None));
    }

    #[test]
    fn ascii_ci_search_matches_without_lowercasing_allocations() {
        assert!(contains_ascii_ci(b"GET /Api/Token HTTP/1.1", b"api/token"));
        assert!(!contains_ascii_ci(b"GET /home HTTP/1.1", b"secret"));
        assert!(contains_ascii_ci(b"abc", b""));
    }
}
