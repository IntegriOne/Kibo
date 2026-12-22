//! Multi-step scan configuration wizard state and URL derivation from NewScanWizard.
use super::{
    api_definition_panel::ApiDefinitionPanel,
    api_details_panel::ApiDetailsPanel,
    scan_config_panel::{Mode, ScanConfigPanel},
};
use crate::{
    core::http_service::HttpService,
    engine::{rust_scanner::ScanMode, scan_config::ScanConfig},
};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanKind {
    CrawlAndAudit,
    Crawl,
    ApiOnly,
}

impl ScanKind {
    pub const ALL: [Self; 3] = [Self::CrawlAndAudit, Self::Crawl, Self::ApiOnly];

    pub fn title(self) -> &'static str {
        match self {
            Self::CrawlAndAudit => "Crawl and audit",
            Self::Crawl => "Crawl",
            Self::ApiOnly => "API-only scan",
        }
    }

    pub fn scan_mode(self) -> ScanMode {
        match self {
            Self::CrawlAndAudit => ScanMode::CrawlAndAudit,
            Self::Crawl => ScanMode::CrawlOnly,
            Self::ApiOnly => ScanMode::ActiveAuditOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WizardStep {
    ScanType,
    ScanDetails,
    ApiDefinition,
    ApiDetails,
    ScanConfiguration,
    ApplicationLogin,
    ResourcePool,
}

impl WizardStep {
    pub const WEB_STEPS: [Self; 5] = [
        Self::ScanType,
        Self::ScanDetails,
        Self::ScanConfiguration,
        Self::ApplicationLogin,
        Self::ResourcePool,
    ];
    pub const API_STEPS: [Self; 5] = [
        Self::ScanType,
        Self::ApiDefinition,
        Self::ApiDetails,
        Self::ScanConfiguration,
        Self::ResourcePool,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ScanType => "Scan type",
            Self::ScanDetails => "Scan details",
            Self::ApiDefinition => "API definition",
            Self::ApiDetails => "API details",
            Self::ScanConfiguration => "Scan configuration",
            Self::ApplicationLogin => "Application login",
            Self::ResourcePool => "Resource pool",
        }
    }
}

/// Independent task configuration copy produced only when the wizard is confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedScan {
    pub kind: ScanKind,
    pub mode: ScanMode,
    pub target_urls: Vec<String>,
    pub config: ScanConfig,
    pub api_details: Option<ApiDetailsPanel>,
    pub isolated: bool,
    pub per_site: bool,
    pub resource_pool_name: String,
    pub custom_scope: String,
}

/// Wizard draft managing target URLs, API definitions, and preset selection separately
/// from saved library entries and running tasks until explicit confirmation.
#[derive(Clone)]
pub struct NewScanWizard {
    pub chosen_kind: Option<ScanKind>,
    pub step: WizardStep,
    pub urls_text: String,
    pub all_protocols: bool,
    pub isolated: bool,
    pub per_site: bool,
    pub custom_scope: String,
    pub web_config: ScanConfigPanel,
    pub api_config: ScanConfigPanel,
    pub api_definition: ApiDefinitionPanel,
    pub resource_pool_name: String,
    started: bool,
}

impl Default for NewScanWizard {
    fn default() -> Self {
        let mut web_config = ScanConfigPanel::new(Mode::CrawlAndAudit);
        let mut api_config = ScanConfigPanel::new(Mode::Audit);
        web_config.require_choice();
        api_config.require_choice();
        Self {
            chosen_kind: None,
            step: WizardStep::ScanType,
            urls_text: String::new(),
            all_protocols: true,
            isolated: false,
            per_site: false,
            custom_scope: String::new(),
            web_config,
            api_config,
            api_definition: ApiDefinitionPanel::default(),
            resource_pool_name: "Default resource pool".into(),
            started: false,
        }
    }
}

impl NewScanWizard {
    pub fn started(&self) -> bool {
        self.started
    }

    pub fn choose_kind(&mut self, kind: ScanKind) {
        self.chosen_kind = Some(kind);
        self.started = false;
        let allowed = self.visible_steps();
        if !allowed.contains(&self.step) {
            self.step = WizardStep::ScanType;
        }
    }

    pub fn visible_steps(&self) -> &'static [WizardStep] {
        match self.chosen_kind {
            None => &WizardStep::WEB_STEPS[..1],
            Some(ScanKind::ApiOnly) => &WizardStep::API_STEPS,
            Some(ScanKind::CrawlAndAudit | ScanKind::Crawl) => &WizardStep::WEB_STEPS,
        }
    }

    pub fn select_step(&mut self, step: WizardStep) {
        if self.chosen_kind.is_none() {
            self.step = WizardStep::ScanType;
            return;
        }
        if self.visible_steps().contains(&step) {
            self.step = step;
        }
    }

    pub fn active_config_panel(&self) -> &ScanConfigPanel {
        if self.chosen_kind == Some(ScanKind::ApiOnly) {
            &self.api_config
        } else {
            &self.web_config
        }
    }

    pub fn active_config_panel_mut(&mut self) -> &mut ScanConfigPanel {
        if self.chosen_kind == Some(ScanKind::ApiOnly) {
            &mut self.api_config
        } else {
            &mut self.web_config
        }
    }

    pub fn target_urls(&self) -> Vec<String> {
        if self.chosen_kind == Some(ScanKind::ApiOnly) {
            return self.api_definition.seed_urls();
        }
        self.urls_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub fn config(&self) -> ScanConfig {
        self.active_config_panel().config()
    }

    pub fn cancel(&mut self) {
        self.started = false;
        self.step = WizardStep::ScanType;
    }

    /// Validates draft inputs and emits an isolated configuration snapshot for one task.
    pub fn confirm(&mut self) -> Result<ConfirmedScan, String> {
        let kind = self.chosen_kind.ok_or("Select a scan type.")?;
        let urls = self.target_urls();
        if kind == ScanKind::ApiOnly {
            if self.api_definition.endpoints().is_empty() {
                self.step = WizardStep::ApiDefinition;
                return Err("Upload an API definition first.".into());
            }
            if urls.is_empty() {
                self.step = WizardStep::ApiDefinition;
                return Err(
                    "The definition has no base URL. Enter the base URL so endpoints resolve."
                        .into(),
                );
            }
        } else {
            let Some(first) = urls.first() else {
                self.step = WizardStep::ScanDetails;
                return Err("Enter at least one URL to scan.".into());
            };
            let parsed = Url::parse(first).map_err(|_| {
                "Could not parse that URL. Use the form https://host/path.".to_owned()
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                self.step = WizardStep::ScanDetails;
                return Err("Could not parse that URL. Use the form https://host/path.".into());
            }
        }
        let panel = self.active_config_panel();
        if !panel.chosen() {
            self.step = WizardStep::ScanConfiguration;
            return Err("Select a scan configuration.".into());
        }
        panel.validate()?;
        let config = panel.config();
        let api_details = (kind == ScanKind::ApiOnly)
            .then(|| self.api_definition.details().cloned())
            .flatten();
        let per_site = self.per_site && urls.len() > 1;
        self.started = true;
        Ok(ConfirmedScan {
            kind,
            mode: kind.scan_mode(),
            target_urls: urls,
            config,
            api_details,
            isolated: self.isolated,
            per_site,
            resource_pool_name: self.resource_pool_name.clone(),
            custom_scope: self.custom_scope.clone(),
        })
    }
}

/// Offers starting URLs for a scope host rule only when user browsing reached one exact matching site.
pub fn starting_urls(protocol: &str, host: &str, port: &str, seen: &[String]) -> Vec<String> {
    let any_protocol = protocol.trim().is_empty() || protocol.trim().eq_ignore_ascii_case("any");
    let parsed_port = port.trim().parse::<u16>().ok();
    let mut out = Vec::new();
    for site in seen {
        let Ok(url) = Url::parse(site) else {
            continue;
        };
        let Some(site_host) = url.host_str() else {
            continue;
        };
        if !site_host.eq_ignore_ascii_case(host.trim()) {
            continue;
        }
        if !any_protocol && !url.scheme().eq_ignore_ascii_case(protocol.trim()) {
            continue;
        }
        let site_port = url.port_or_known_default().unwrap_or(0);
        if let Some(want_port) = parsed_port
            && site_port != want_port
        {
            continue;
        }
        let svc = HttpService::new(
            site_host,
            site_port,
            url.scheme().eq_ignore_ascii_case("https"),
        );
        let candidate = format!("{svc}/");
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    if out.len() == 1 { out } else { Vec::new() }
}

/// Resolves scheme-less host/path scope prefixes against browsing history without guessing ambiguities.
pub fn prefix_urls(prefix: &str, seen: &[String]) -> Vec<String> {
    let (host_port, path) = match prefix.find('/') {
        Some(idx) => (&prefix[..idx], &prefix[idx..]),
        None => (prefix, "/"),
    };
    let (host, port) = match host_port.rfind(':') {
        Some(idx)
            if !host_port[idx + 1..].is_empty()
                && host_port[idx + 1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            (&host_port[..idx], &host_port[idx + 1..])
        }
        _ => (host_port, ""),
    };
    starting_urls("any", host, port, seen)
        .into_iter()
        .map(|base| format!("{}{}", base.trim_end_matches('/'), path))
        .collect()
}
