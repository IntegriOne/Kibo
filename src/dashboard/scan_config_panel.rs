//! Local library, resource limits and exclusions from ScanConfigPanel.
use crate::engine::{
    scan_config::{INJECT_ALL, Options, RPC_ALL, ScanConfig, Skip, TierDials},
    scan_config_store::ScanConfigStore,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    CrawlAndAudit,
    Crawl,
    Audit,
    PassiveCrawl,
}

impl Mode {
    pub const ALL: [Self; 4] = [
        Self::CrawlAndAudit,
        Self::Crawl,
        Self::Audit,
        Self::PassiveCrawl,
    ];
}

pub const PRESETS: [(&str, &str); 5] = [
    (
        "Lightweight",
        "Quick feedback on a site's security. Finishes within 15 minutes.",
    ),
    (
        "Fast",
        "More coverage with scan times still short. Usually finishes within an hour.",
    ),
    (
        "Balanced",
        "A middle course between coverage and speed. Usually finishes within a few hours.",
    ),
    (
        "Deep",
        "The fullest coverage. How long it takes depends on the size and complexity of the site.",
    ),
    (
        "Custom",
        "Configure the default scan settings to meet your needs.",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved(String),
    NeedsReplaceConfirmation(String),
    Error(String),
}

pub fn int_of(text: &str, blank: i32) -> i32 {
    parse_optional_non_negative(text, blank).unwrap_or(blank)
}

fn parse_optional_non_negative(text: &str, blank: i32) -> Result<i32, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(blank);
    }
    let parsed = trimmed
        .parse::<i32>()
        .map_err(|_| format!("Invalid whole number: \"{trimmed}\""))?;
    if parsed < 0 {
        return Err(format!("Value must be zero or greater: \"{trimmed}\""));
    }
    Ok(parsed)
}
pub fn timeout_of(connect: &str, request: &str) -> i32 {
    int_of(connect, -1).max(int_of(request, -1))
}
fn display_signed(n: i32, blank: i32) -> String {
    if n <= blank {
        String::new()
    } else {
        n.to_string()
    }
}

fn default_rules() -> Vec<Skip> {
    let mut rules = Vec::new();
    let mut group = |all_tests: bool, parameter: &str, names: &[&str]| {
        for &name in names {
            rules.push(Skip {
                parameter: parameter.into(),
                all_tests,
                match_type: if name.ends_with('*') {
                    "Matches regex"
                } else {
                    "Is"
                }
                .into(),
                expression: name.into(),
            });
        }
    };
    group(false, "Cookie", &["aspsessionid.*", "asp.net_sessionid"]);
    group(
        false,
        "Body parameter",
        &[
            "__eventtarget",
            "__eventargument",
            "__viewstate",
            "__eventvalidation",
        ],
    );
    group(
        false,
        "Any parameter",
        &["jsessionid", "cfid", "cftoken", "phpsessid", "sessionid"],
    );
    group(
        true,
        "XML attribute",
        &[
            "version",
            "encoding",
            "standalone",
            "xmlns.*",
            "xml:lang",
            "lang",
        ],
    );
    group(
        true,
        "Cookie",
        &["_ga", "_gid", "_gat", "_ga_.*", "_gac_.*", "aws.*"],
    );
    rules
}

#[derive(Clone)]
struct Rule {
    enabled: bool,
    value: Skip,
}

#[derive(Clone)]
pub struct ScanConfigPanel {
    mode: Mode,
    must_choose: bool,
    preset_choice: Option<String>,
    base: ScanConfig,
    name: String,
    pub max_depth: String,
    pub max_crawl_min: String,
    pub max_scan_min: String,
    pub crawl: [String; 2],
    pub audit: [String; 2],
    pub max_locations: String,
    pub max_requests: String,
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
    pub robots: bool,
    pub sitemap: bool,
    pub hidden_links: bool,
    pub click_all: bool,
    pub user_agent: String,
    pub graphql_common: bool,
    pub sitemap_max: String,
    pub api_definitions: bool,
    pub wsdl: bool,
    pub graphql: bool,
    inherited: bool,
    rules: Vec<Rule>,
    saved: Vec<String>,
    library_loaded: bool,
    selected: Option<String>,
    replace: Option<String>,
    confirm_delete: Option<String>,
    notice: Option<Result<String, String>>,
}
impl Default for ScanConfigPanel {
    fn default() -> Self {
        Self::new(Mode::CrawlAndAudit)
    }
}
impl ScanConfigPanel {
    pub fn custom_defaults() -> ScanConfig {
        let balanced = ScanConfig::preset("Balanced");
        let dials = TierDials {
            crawl_depth: 4,
            crawl_duration_min: 150,
            submit_forms: true,
            ajax_spider: true,
            ajax_max_duration_min: 0,
            ajax_max_depth: 10,
            ajax_max_states: 0,
            attack_strength: "MEDIUM".into(),
            alert_threshold: "MEDIUM".into(),
            injectable_mask: balanced.injectable_mask(),
            rpc_mask: balanced.rpc_mask(),
            delay_ms: 0,
            scan_duration_min: 0,
        };
        let opts = Options {
            robots: true,
            sitemap: true,
            hidden_links: true,
            click_all: true,
            user_agent: String::new(),
            crawl_timeout_secs: -1,
            audit_timeout_secs: -1,
            max_locations: 1500,
            max_requests: 0,
            skips: Some(default_rules()),
            graphql_common: false,
            sitemap_max: 1000,
            api_definitions: true,
            wsdl: true,
            graphql: true,
        };
        ScanConfig::from_dials("Custom", &dials, &opts)
    }

    pub fn new(mode: Mode) -> Self {
        let initial = if mode == Mode::PassiveCrawl {
            Self::custom_defaults()
        } else {
            ScanConfig::preset("Balanced")
        };
        let mut panel = Self::from_config(initial);
        panel.mode = mode;
        panel.preset_choice = Some(if mode == Mode::PassiveCrawl {
            "Custom".into()
        } else {
            "Balanced".into()
        });
        panel
    }

    pub fn from_config(config: ScanConfig) -> Self {
        let mut panel = Self {
            mode: Mode::CrawlAndAudit,
            must_choose: false,
            preset_choice: (!config.name.is_empty()).then(|| config.name.clone()),
            base: config.clone(),
            name: config.name.clone(),
            max_depth: String::new(),
            max_crawl_min: String::new(),
            max_scan_min: String::new(),
            crawl: [String::new(), String::new()],
            audit: [String::new(), String::new()],
            max_locations: String::new(),
            max_requests: String::new(),
            submit_forms: true,
            ajax_spider: true,
            ajax_max_duration_min: 0,
            ajax_max_depth: 10,
            ajax_max_states: 0,
            attack_strength: "HIGH".into(),
            alert_threshold: "MEDIUM".into(),
            injectable_mask: INJECT_ALL,
            rpc_mask: RPC_ALL,
            delay_ms: 0,
            robots: true,
            sitemap: true,
            hidden_links: true,
            click_all: false,
            user_agent: String::new(),
            graphql_common: false,
            sitemap_max: String::new(),
            api_definitions: true,
            wsdl: true,
            graphql: true,
            inherited: true,
            rules: Vec::new(),
            saved: Vec::new(),
            library_loaded: false,
            selected: None,
            replace: None,
            confirm_delete: None,
            notice: None,
        };
        panel.apply(&config);
        panel
    }

    pub fn apply(&mut self, config: &ScanConfig) {
        let dials = config.dials();
        let options = config.options();
        let malformed = config.malformed_skip_rows();
        self.base = config.clone();
        self.name.clone_from(&config.name);
        self.max_depth = display_signed(dials.crawl_depth, -1);
        self.max_crawl_min = display_signed(dials.crawl_duration_min, 0);
        self.max_scan_min = display_signed(dials.scan_duration_min, 0);
        self.submit_forms = dials.submit_forms;
        self.ajax_spider = dials.ajax_spider;
        self.ajax_max_duration_min = dials.ajax_max_duration_min;
        self.ajax_max_depth = dials.ajax_max_depth;
        self.ajax_max_states = dials.ajax_max_states;
        self.attack_strength = dials.attack_strength;
        self.alert_threshold = dials.alert_threshold;
        self.injectable_mask = dials.injectable_mask;
        self.rpc_mask = dials.rpc_mask;
        self.delay_ms = dials.delay_ms;

        self.crawl = [
            String::new(),
            display_signed(options.crawl_timeout_secs, -1),
        ];
        self.audit = [
            String::new(),
            display_signed(options.audit_timeout_secs, -1),
        ];
        self.max_locations = display_signed(options.max_locations, 0);
        self.max_requests = display_signed(options.max_requests, 0);
        self.robots = options.robots;
        self.sitemap = options.sitemap;
        self.hidden_links = options.hidden_links;
        self.click_all = options.click_all;
        self.user_agent = options.user_agent;
        self.graphql_common = options.graphql_common;
        self.sitemap_max = display_signed(options.sitemap_max, 0);
        self.api_definitions = options.api_definitions;
        self.wsdl = options.wsdl;
        self.graphql = options.graphql;
        self.inherited = options.skips.is_none();
        self.rules = options
            .skips
            .unwrap_or_else(default_rules)
            .into_iter()
            .map(|value| Rule {
                enabled: true,
                value,
            })
            .collect();
        if !malformed.is_empty() {
            self.notice = Some(Err(format!(
                "Ignored {} malformed exclusion row(s) while keeping unknown properties intact.",
                malformed.len()
            )));
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn require_choice(&mut self) {
        self.must_choose = true;
        self.preset_choice = None;
    }

    pub fn chosen(&self) -> bool {
        !self.must_choose || self.preset_choice.is_some()
    }

    pub fn preset_name(&self) -> &str {
        self.preset_choice.as_deref().unwrap_or("Custom")
    }

    pub fn select_preset(&mut self, name: &str) {
        let was_custom = self.preset_choice.as_deref() == Some("Custom");
        let trimmed = name.trim();
        self.preset_choice = Some(trimmed.to_owned());
        if trimmed == "Custom" {
            if !was_custom {
                self.apply(&Self::custom_defaults());
            }
        } else {
            self.apply(&ScanConfig::preset(trimmed));
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        parse_optional_non_negative(&self.max_depth, 0)?;
        parse_optional_non_negative(&self.max_crawl_min, 0)?;
        parse_optional_non_negative(&self.max_scan_min, 0)?;
        parse_optional_non_negative(&self.crawl[0], -1)?;
        parse_optional_non_negative(&self.crawl[1], -1)?;
        parse_optional_non_negative(&self.audit[0], -1)?;
        parse_optional_non_negative(&self.audit[1], -1)?;
        parse_optional_non_negative(&self.max_locations, 0)?;
        parse_optional_non_negative(&self.max_requests, 0)?;
        parse_optional_non_negative(&self.sitemap_max, 0)?;
        Ok(())
    }
    pub fn has_open_modal(&self) -> bool {
        self.replace.is_some() || self.confirm_delete.is_some()
    }
    pub fn pending_replace(&self) -> Option<&str> {
        self.replace.as_deref()
    }
    pub fn config(&self) -> ScanConfig {
        let skips = (!self.inherited).then(|| {
            self.rules
                .iter()
                .filter(|r| r.enabled)
                .map(|r| r.value.clone())
                .collect()
        });
        let options = Options {
            robots: self.robots,
            sitemap: self.sitemap,
            hidden_links: self.hidden_links,
            click_all: self.click_all,
            user_agent: self.user_agent.trim().to_owned(),
            crawl_timeout_secs: timeout_of(&self.crawl[0], &self.crawl[1]),
            audit_timeout_secs: timeout_of(&self.audit[0], &self.audit[1]),
            max_locations: int_of(&self.max_locations, 0),
            max_requests: int_of(&self.max_requests, 0),
            skips,
            graphql_common: self.graphql_common,
            sitemap_max: int_of(&self.sitemap_max, 0),
            api_definitions: self.api_definitions,
            wsdl: self.wsdl,
            graphql: self.graphql,
        };
        let dials = TierDials {
            crawl_depth: int_of(&self.max_depth, 0),
            crawl_duration_min: int_of(&self.max_crawl_min, 0),
            submit_forms: self.submit_forms,
            ajax_spider: self.ajax_spider,
            ajax_max_duration_min: self.ajax_max_duration_min,
            ajax_max_depth: self.ajax_max_depth,
            ajax_max_states: self.ajax_max_states,
            attack_strength: self.attack_strength.clone(),
            alert_threshold: self.alert_threshold.clone(),
            injectable_mask: self.injectable_mask,
            rpc_mask: self.rpc_mask,
            delay_ms: self.delay_ms,
            scan_duration_min: int_of(&self.max_scan_min, 0),
        };
        let mut config = self.base.with_dials(&dials).with(&options);
        config.name = if !self.name.trim().is_empty() {
            self.name.trim().to_owned()
        } else {
            self.preset_name().to_owned()
        };
        config
    }
    pub fn load_from_store(&mut self, store: &ScanConfigStore, name: &str) -> Result<(), String> {
        let loaded = store.load(name).map_err(|e| e.to_string())?;
        self.preset_choice = Some("Custom".into());
        self.selected = Some(name.to_owned());
        self.apply(&loaded);
        self.notice = Some(Ok(format!("Loaded preset \"{name}\" into wizard draft.")));
        Ok(())
    }
    pub fn request_save(&mut self, store: &ScanConfigStore, name: &str) -> SaveOutcome {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            let msg = "Enter a name for this configuration.".to_owned();
            self.notice = Some(Err(msg.clone()));
            return SaveOutcome::Error(msg);
        }
        if let Err(err) = self.validate() {
            self.notice = Some(Err(err.clone()));
            return SaveOutcome::Error(err);
        }
        if store.exists(trimmed) {
            self.replace = Some(trimmed.to_owned());
            return SaveOutcome::NeedsReplaceConfirmation(trimmed.to_owned());
        }
        let cfg = self.config();
        match store.save(trimmed, &cfg) {
            Ok(()) => {
                self.selected = Some(trimmed.to_owned());
                self.replace = None;
                self.refresh_with_notice(store, false);
                self.notice = Some(Ok(format!("Saved configuration \"{trimmed}\".")));
                SaveOutcome::Saved(trimmed.to_owned())
            }
            Err(err) => {
                let msg = err.to_string();
                self.notice = Some(Err(msg.clone()));
                SaveOutcome::Error(msg)
            }
        }
    }
    pub fn confirm_replace(&mut self, store: &ScanConfigStore) -> Result<String, String> {
        let Some(name) = self.replace.take() else {
            return Err("No configuration replacement is pending.".into());
        };
        if let Err(err) = self.validate() {
            self.notice = Some(Err(err.clone()));
            return Err(err);
        }
        let cfg = self.config();
        store.save(&name, &cfg).map_err(|e| {
            let msg = e.to_string();
            self.notice = Some(Err(msg.clone()));
            msg
        })?;
        self.selected = Some(name.clone());
        self.refresh_with_notice(store, false);
        self.notice = Some(Ok(format!("Replaced saved configuration \"{name}\".")));
        Ok(name)
    }
    pub fn cancel_replace(&mut self) {
        self.replace = None;
    }
    pub fn saved_names(&self) -> &[String] {
        &self.saved
    }
    pub fn notice(&self) -> Option<&Result<String, String>> {
        self.notice.as_ref()
    }
    pub fn refresh(&mut self, store: &ScanConfigStore) {
        self.refresh_with_notice(store, true);
    }
    fn refresh_with_notice(&mut self, store: &ScanConfigStore, clear_notice: bool) {
        self.library_loaded = true;
        match store.names() {
            Ok(names) => {
                if !self
                    .selected
                    .as_ref()
                    .is_some_and(|name| names.contains(name))
                {
                    self.selected = names.first().cloned();
                }
                self.saved = names;
                if clear_notice {
                    self.notice = None;
                }
            }
            Err(error) => self.notice = Some(Err(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_config_panel_builds_valid_config_and_preserves_defaults() {
        let panel = ScanConfigPanel::default();
        assert!(panel.validate().is_ok());
        assert!(!panel.has_open_modal());
    }
}
