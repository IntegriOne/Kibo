//! Local metadata and exclusions from saved ScanConfig records.
//! Imported configurations are never compiled, evaluated, or activated automatically.
use std::collections::BTreeMap;

pub type Properties = BTreeMap<String, String>;

pub const PARAMETER_LABELS: [&str; 7] = [
    "Any parameter",
    "URL parameter",
    "Body parameter",
    "Cookie",
    "HTTP header",
    "XML attribute",
    "JSON parameter",
];

pub const MATCH_TYPE_LABELS: [&str; 2] = ["Is", "Matches regex"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skip {
    pub parameter: String,
    pub match_type: String,
    pub expression: String,
    pub all_tests: bool,
}
impl Skip {
    pub fn type_id(&self) -> i32 {
        match self.parameter.trim() {
            "URL parameter" => 1,
            "Body parameter" => 2,
            "Cookie" => 4,
            "HTTP header" => 8,
            "JSON parameter" => 37,
            _ => -1,
        }
    }
    pub fn parameter_label(&self) -> &str {
        let trimmed = self.parameter.trim();
        if trimmed.is_empty() {
            "Any parameter"
        } else {
            trimmed
        }
    }
    /// Produce the original display string, without evaluating or activating project patterns.
    pub fn regex(&self) -> String {
        let value = self.expression.trim();
        if self.match_type.trim() == "Matches regex" {
            format!("(?i){value}")
        } else {
            format!(r"(?i)\Q{}\E", value.replace(r"\E", r"\E\\E\Q"))
        }
    }
    fn parse(text: &str) -> Option<Self> {
        let mut cells = text.splitn(4, '\t');
        let all = cells.next()?.trim();
        let parameter = cells.next()?.trim().to_owned();
        let match_type = cells.next()?.trim().to_owned();
        let expression = cells.next()?.to_owned();
        Some(Self {
            all_tests: all.eq_ignore_ascii_case("true"),
            parameter,
            match_type,
            expression,
        })
    }
    fn encode(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}",
            self.all_tests, self.parameter, self.match_type, self.expression
        )
    }
}

pub const INJECT_QUERY: i32 = 1;
pub const INJECT_BODY: i32 = 2;
pub const INJECT_PATH: i32 = 4;
pub const INJECT_HEADERS: i32 = 8;
pub const INJECT_COOKIE: i32 = 16;
pub const INJECT_ALL: i32 =
    INJECT_QUERY | INJECT_BODY | INJECT_PATH | INJECT_HEADERS | INJECT_COOKIE;

pub const RPC_MULTIPART: i32 = 1;
pub const RPC_XML: i32 = 2;
pub const RPC_JSON: i32 = 4;
pub const RPC_GWT: i32 = 8;
pub const RPC_ODATA: i32 = 16;
pub const RPC_ALL: i32 = RPC_MULTIPART | RPC_XML | RPC_JSON | RPC_GWT | RPC_ODATA;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub robots: bool,
    pub sitemap: bool,
    pub hidden_links: bool,
    pub click_all: bool,
    pub user_agent: String,
    pub crawl_timeout_secs: i32,
    pub audit_timeout_secs: i32,
    pub max_locations: i32,
    pub max_requests: i32,
    /// None means inherited rules. Some(empty) means an explicitly empty list.
    pub skips: Option<Vec<Skip>>,
    pub graphql_common: bool,
    pub sitemap_max: i32,
    pub api_definitions: bool,
    pub wsdl: bool,
    pub graphql: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            robots: true,
            sitemap: true,
            hidden_links: true,
            click_all: false,
            user_agent: String::new(),
            crawl_timeout_secs: -1,
            audit_timeout_secs: -1,
            max_locations: 0,
            max_requests: 0,
            skips: None,
            graphql_common: false,
            sitemap_max: 0,
            api_definitions: true,
            wsdl: true,
            graphql: true,
        }
    }
}
impl Options {
    pub fn reads_wsdl(&self) -> bool {
        self.api_definitions && self.wsdl
    }
    pub fn asks_graphql(&self) -> bool {
        self.api_definitions && self.graphql && self.graphql_common
    }
}

/// Core tier dials shared with `ScanConfig` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierDials {
    pub crawl_depth: i32,
    pub crawl_duration_min: i32,
    pub submit_forms: bool,
    pub ajax_spider: bool,
    pub ajax_max_duration_min: i32,
    pub ajax_max_depth: i32,
    pub ajax_max_states: i32,
    pub attack_strength: String,
    pub alert_threshold: String,
    pub injectable_mask: i32,
    pub rpc_mask: i32,
    pub delay_ms: i32,
    pub scan_duration_min: i32,
}

impl Default for TierDials {
    fn default() -> Self {
        Self {
            crawl_depth: 10,
            crawl_duration_min: 5,
            submit_forms: true,
            ajax_spider: true,
            ajax_max_duration_min: 10,
            ajax_max_depth: 10,
            ajax_max_states: 0,
            attack_strength: "HIGH".into(),
            alert_threshold: "MEDIUM".into(),
            injectable_mask: INJECT_ALL,
            rpc_mask: RPC_ALL,
            delay_ms: 0,
            scan_duration_min: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanConfig {
    pub name: String,
    // Preserve unfamiliar fields without interpreting or activating their values.
    fields: Properties,
}
impl ScanConfig {
    pub fn from_properties(fallback: &str, mut fields: Properties) -> Self {
        let name = fields.remove("name").unwrap_or_else(|| fallback.to_owned());
        Self { name, fields }
    }
    pub fn from_dials(name: impl Into<String>, dials: &TierDials, options: &Options) -> Self {
        let base = Self {
            name: name.into(),
            fields: Properties::new(),
        };
        base.with_dials(dials).with(options)
    }
    pub fn preset(name: &str) -> Self {
        let (canonical, dials) = match name.trim() {
            "Lightweight" => (
                "Lightweight",
                TierDials {
                    crawl_depth: 2,
                    crawl_duration_min: 1,
                    ajax_max_duration_min: 2,
                    ajax_max_depth: 5,
                    ajax_max_states: 20,
                    attack_strength: "LOW".into(),
                    ..TierDials::default()
                },
            ),
            "Fast" => (
                "Fast",
                TierDials {
                    crawl_depth: 5,
                    crawl_duration_min: 3,
                    ajax_max_duration_min: 5,
                    ajax_max_depth: 10,
                    ajax_max_states: 40,
                    attack_strength: "MEDIUM".into(),
                    ..TierDials::default()
                },
            ),
            "Deep" => (
                "Deep",
                TierDials {
                    crawl_depth: 0,
                    crawl_duration_min: 0,
                    ajax_max_duration_min: 0,
                    ajax_max_depth: 0,
                    ajax_max_states: 0,
                    attack_strength: "INSANE".into(),
                    ..TierDials::default()
                },
            ),
            _ => ("Balanced", TierDials::default()),
        };
        Self {
            name: canonical.into(),
            fields: Properties::new(),
        }
        .with_dials(&dials)
    }
    pub fn crawl_default() -> Self {
        Self::preset("Fast")
    }
    pub fn fields(&self) -> &Properties {
        &self.fields
    }
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
    fn i32_field(&self, key: &str, default: i32) -> i32 {
        self.fields
            .get(key)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(default)
    }
    fn bool_field(&self, key: &str, default: bool) -> bool {
        match self.fields.get(key).map(|v| v.trim()) {
            Some(v) if v.eq_ignore_ascii_case("true") => true,
            Some(v) if v.eq_ignore_ascii_case("false") => false,
            _ => default,
        }
    }
    pub fn dials(&self) -> TierDials {
        let d = TierDials::default();
        TierDials {
            crawl_depth: self.i32_field("crawlDepth", d.crawl_depth),
            crawl_duration_min: self.i32_field("crawlDurationMin", d.crawl_duration_min),
            submit_forms: self.bool_field("submitForms", d.submit_forms),
            ajax_spider: self.bool_field("ajaxSpider", d.ajax_spider),
            ajax_max_duration_min: self.i32_field("ajaxMaxDurationMin", d.ajax_max_duration_min),
            ajax_max_depth: self.i32_field("ajaxMaxDepth", d.ajax_max_depth),
            ajax_max_states: self.i32_field("ajaxMaxStates", d.ajax_max_states),
            attack_strength: self
                .fields
                .get("attackStrength")
                .cloned()
                .unwrap_or(d.attack_strength),
            alert_threshold: self
                .fields
                .get("alertThreshold")
                .cloned()
                .unwrap_or(d.alert_threshold),
            injectable_mask: self.i32_field("injectableMask", d.injectable_mask),
            rpc_mask: self.i32_field("rpcMask", d.rpc_mask),
            delay_ms: self.i32_field("delayMs", d.delay_ms),
            scan_duration_min: self.i32_field("scanDurationMin", d.scan_duration_min),
        }
    }
    pub fn with_dials(&self, dials: &TierDials) -> Self {
        let mut copy = self.clone();
        for (key, value) in [
            ("crawlDepth", dials.crawl_depth.to_string()),
            ("crawlDurationMin", dials.crawl_duration_min.to_string()),
            ("submitForms", dials.submit_forms.to_string()),
            ("ajaxSpider", dials.ajax_spider.to_string()),
            (
                "ajaxMaxDurationMin",
                dials.ajax_max_duration_min.to_string(),
            ),
            ("ajaxMaxDepth", dials.ajax_max_depth.to_string()),
            ("ajaxMaxStates", dials.ajax_max_states.to_string()),
            ("attackStrength", dials.attack_strength.clone()),
            ("alertThreshold", dials.alert_threshold.clone()),
            ("injectableMask", dials.injectable_mask.to_string()),
            ("rpcMask", dials.rpc_mask.to_string()),
            ("delayMs", dials.delay_ms.to_string()),
            ("scanDurationMin", dials.scan_duration_min.to_string()),
        ] {
            copy.fields.insert(key.into(), value);
        }
        copy
    }
    pub fn crawl_depth(&self) -> i32 {
        self.dials().crawl_depth
    }
    pub fn crawl_duration_min(&self) -> i32 {
        self.dials().crawl_duration_min
    }
    pub fn submit_forms(&self) -> bool {
        self.dials().submit_forms
    }
    pub fn ajax_spider(&self) -> bool {
        self.dials().ajax_spider
    }
    pub fn ajax_max_duration_min(&self) -> i32 {
        self.dials().ajax_max_duration_min
    }
    pub fn ajax_max_depth(&self) -> i32 {
        self.dials().ajax_max_depth
    }
    pub fn ajax_max_states(&self) -> i32 {
        self.dials().ajax_max_states
    }
    pub fn attack_strength(&self) -> String {
        self.dials().attack_strength
    }
    pub fn alert_threshold(&self) -> String {
        self.dials().alert_threshold
    }
    pub fn injectable_mask(&self) -> i32 {
        self.dials().injectable_mask
    }
    pub fn rpc_mask(&self) -> i32 {
        self.dials().rpc_mask
    }
    pub fn delay_ms(&self) -> i32 {
        self.dials().delay_ms
    }
    pub fn scan_duration_min(&self) -> i32 {
        self.dials().scan_duration_min
    }
    /// Reports malformed counts and rows in an archived skip list without applying it.
    pub fn malformed_skip_rows(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let Some(raw_count) = self.fields.get("skips") else {
            return out;
        };
        let Ok(parsed_count) = raw_count.trim().parse::<i32>() else {
            out.push(("skips".to_owned(), raw_count.clone()));
            return out;
        };
        if parsed_count < 0 {
            out.push(("skips".to_owned(), raw_count.clone()));
            return out;
        }
        let declared = parsed_count as usize;
        // A truncated archive must be visible without allocating per missing row.
        if declared > self.fields.len() {
            out.push(("skips".to_owned(), raw_count.clone()));
        }
        let count = declared.min(self.fields.len());
        for i in 0..count {
            let key = format!("skip.{i}");
            match self.fields.get(&key) {
                Some(entry) if Skip::parse(entry).is_none() => out.push((key, entry.clone())),
                None => out.push((key, String::new())),
                Some(_) => {}
            }
        }
        out
    }
    pub fn options(&self) -> Options {
        let skips = self.fields.get("skips").map(|_| {
            let count = (self.i32_field("skips", 0).max(0) as usize).min(self.fields.len());
            (0..count)
                .filter_map(|i| {
                    self.fields
                        .get(&format!("skip.{i}"))
                        .and_then(|entry| Skip::parse(entry))
                })
                .collect()
        });
        let defaults = Options::default();
        Options {
            robots: self.bool_field("robots", defaults.robots),
            sitemap: self.bool_field("sitemap", defaults.sitemap),
            hidden_links: self.bool_field("hiddenLinks", defaults.hidden_links),
            click_all: self.bool_field("clickAll", defaults.click_all),
            user_agent: self
                .fields
                .get("userAgent")
                .cloned()
                .unwrap_or(defaults.user_agent),
            crawl_timeout_secs: self.i32_field("crawlTimeoutSecs", defaults.crawl_timeout_secs),
            audit_timeout_secs: self.i32_field("auditTimeoutSecs", defaults.audit_timeout_secs),
            max_locations: self.i32_field("maxLocations", defaults.max_locations),
            max_requests: self.i32_field("maxRequests", defaults.max_requests),
            skips,
            graphql_common: self.bool_field("graphqlCommon", defaults.graphql_common),
            sitemap_max: self.i32_field("sitemapMax", defaults.sitemap_max),
            api_definitions: self.bool_field("apiDefinitions", defaults.api_definitions),
            wsdl: self.bool_field("wsdl", defaults.wsdl),
            graphql: self.bool_field("graphql", defaults.graphql),
        }
    }
    pub fn with(&self, options: &Options) -> Self {
        let mut copy = self.clone();
        for (key, value) in [
            ("robots", options.robots.to_string()),
            ("sitemap", options.sitemap.to_string()),
            ("hiddenLinks", options.hidden_links.to_string()),
            ("clickAll", options.click_all.to_string()),
            ("userAgent", options.user_agent.clone()),
            ("crawlTimeoutSecs", options.crawl_timeout_secs.to_string()),
            ("auditTimeoutSecs", options.audit_timeout_secs.to_string()),
            ("maxLocations", options.max_locations.to_string()),
            ("maxRequests", options.max_requests.to_string()),
            ("graphqlCommon", options.graphql_common.to_string()),
            ("sitemapMax", options.sitemap_max.to_string()),
            ("apiDefinitions", options.api_definitions.to_string()),
            ("wsdl", options.wsdl.to_string()),
            ("graphql", options.graphql.to_string()),
        ] {
            copy.fields.insert(key.into(), value);
        }
        copy.fields.remove("skips");
        copy.fields.retain(|key, _| {
            !key.strip_prefix("skip.")
                .is_some_and(|n| n.parse::<usize>().is_ok())
        });
        if let Some(skips) = &options.skips {
            copy.fields.insert("skips".into(), skips.len().to_string());
            for (index, skip) in skips.iter().enumerate() {
                copy.fields.insert(format!("skip.{index}"), skip.encode());
            }
        }
        copy
    }
    pub fn properties(&self, name: &str) -> Properties {
        let mut out = self.fields.clone();
        out.insert("name".into(), name.trim().into());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_archived_skip_count_is_reported_without_expanding_the_archive() {
        let config = ScanConfig::from_properties(
            "Archived",
            Properties::from([("skips".into(), i32::MAX.to_string())]),
        );

        assert_eq!(
            config.malformed_skip_rows(),
            [
                ("skips".into(), i32::MAX.to_string()),
                ("skip.0".into(), String::new())
            ]
        );
        assert_eq!(config.field("skips"), Some("2147483647"));
    }

    #[test]
    fn local_archive_round_trip_distinguishes_inherited_and_explicit_empty_rows() {
        let imported = ScanConfig::from_properties(
            "Archived",
            Properties::from([("other.setting".into(), "untouched".into())]),
        );
        let mut options = imported.options();
        assert_eq!(options.skips, None);
        options.skips = Some(Vec::new());
        let saved = imported.with(&options);

        let reloaded = ScanConfig::from_properties("Fallback", saved.properties("Archived"));
        assert_eq!(reloaded.name, "Archived");
        assert_eq!(reloaded.options().skips, Some(Vec::new()));
        assert_eq!(reloaded.field("other.setting"), Some("untouched"));
        assert!(reloaded.malformed_skip_rows().is_empty());
    }

    #[test]
    fn scan_config_roundtrips_options_and_skips() {
        let cfg = ScanConfig::from_properties("default", Properties::new());
        let mut opts = cfg.options();
        opts.crawl_timeout_secs = 120;
        opts.max_locations = 250;
        let updated = cfg.with(&opts);
        let read_back = updated.options();
        assert_eq!(read_back.crawl_timeout_secs, 120);
        assert_eq!(read_back.max_locations, 250);
    }
}
