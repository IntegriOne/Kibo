use kibo::{
    core::{http_service::HttpService, scope_rules::Scope},
    dashboard::{
        application_login_panel::{matching, tab_title},
        new_scan_wizard::{NewScanWizard, ScanKind, WizardStep, prefix_urls, starting_urls},
        scan_config_panel::{Mode, SaveOutcome, ScanConfigPanel, int_of, timeout_of},
    },
    engine::{
        rust_scanner::{asks_for_wsdl, crawl_cap, global_timeout_secs, sitemap_locations},
        scan_config::{Options, ScanConfig, Skip},
        scan_config_store::ScanConfigStore,
    },
};
use regex::Regex;

#[test]
fn a_scope_rule_that_names_only_a_host_offers_a_start_only_when_there_is_one_to_offer() {
    let seen = vec![
        "http://127.0.0.1:3000".into(),
        "https://shop.test".into(),
        "http://127.0.0.1:4200".into(),
        "http://one.test:8080".into(),
    ];
    let empty: Vec<String> = Vec::new();
    assert_eq!(starting_urls("any", "127.0.0.1", "", &seen), empty);
    assert_eq!(
        starting_urls("any", "127.0.0.1", "3000", &seen),
        vec!["http://127.0.0.1:3000/"]
    );
    assert_eq!(
        starting_urls("any", "one.test", "", &seen),
        vec!["http://one.test:8080/"]
    );
    assert_eq!(starting_urls("http", "shop.test", "", &seen), empty);
    assert_eq!(starting_urls("any", "new.test", "", &seen), empty);
    assert_eq!(prefix_urls("127.0.0.1", &seen), empty);
    assert_eq!(
        prefix_urls("127.0.0.1:3000/rest", &seen),
        vec!["http://127.0.0.1:3000/rest"]
    );
    assert_eq!(prefix_urls("new.test", &seen), empty);
}

#[test]
fn a_scan_puts_its_own_site_in_scope_and_not_the_hosts_other_ports() {
    let mut s = Scope::default();
    let local_3000 = HttpService::new("127.0.0.1", 3000, false);
    s.include_site(&local_3000);
    assert_eq!(s.include.len(), 1);
    assert_eq!(s.include[0].prefix_text(), Some("http://127.0.0.1:3000"));
    assert!(s.contains(&local_3000, "/rest/x"));
    assert!(!s.contains(&HttpService::new("127.0.0.1", 4200, false), "/"));
    assert!(!s.contains(&HttpService::new("127.0.0.1", 80, false), "/"));
    s.include_site(&local_3000);
    assert_eq!(s.include.len(), 1);

    let mut usual = Scope::default();
    usual.include_site(&HttpService::new("shop.test", 80, false));
    assert!(usual.contains(&HttpService::new("shop.test", 443, true), "/"));
    assert!(usual.contains(&HttpService::new("shop.test", 80, false), "/"));
    assert!(!usual.contains(&HttpService::new("shop.test", 8443, true), "/"));
    assert!(!usual.contains(&HttpService::new("api.shop.test", 443, true), "/"));
}

#[test]
fn the_page_picker_and_login_tab_title_work_as_expected() {
    let pages = vec![
        "http://shop.test/rest/user/Logout".into(),
        "http://shop.test/api/Users/".into(),
        "http://shop.test/rest/user/whoami".into(),
        "http://shop.test/assets/logo.png".into(),
    ];
    assert_eq!(
        matching(&pages, "logout"),
        ["http://shop.test/rest/user/Logout"]
    );
    assert_eq!(
        matching(&pages, "  user  "),
        [
            "http://shop.test/rest/user/Logout",
            "http://shop.test/api/Users/",
            "http://shop.test/rest/user/whoami",
        ]
    );
    assert_eq!(
        matching(&pages, "rest who"),
        ["http://shop.test/rest/user/whoami"]
    );
    assert_eq!(matching(&pages, "").len(), 4);
    assert!(matching(&pages, "signout").is_empty());

    assert_eq!(tab_title("Out of scope", 0), "Out of scope");
    assert_eq!(tab_title("Out of scope", 3), "Out of scope (3)");
}

#[test]
fn the_configuration_panel_builds_in_every_mode_and_roundtrips_presets() {
    for mode in Mode::ALL {
        let panel = ScanConfigPanel::new(mode);
        assert!(panel.validate().is_ok());
    }

    assert_eq!(int_of("", 0), 0);
    assert_eq!(int_of(" 150 ", 0), 150);
    assert_eq!(int_of("abc", 7), 7);

    let mut panel = ScanConfigPanel::new(Mode::CrawlAndAudit);
    for name in ["Lightweight", "Fast", "Balanced", "Deep"] {
        let preset = ScanConfig::preset(name);
        panel.apply(&preset);
        let back = panel.config();
        assert_eq!(
            back.crawl_depth(),
            preset.crawl_depth(),
            "{name}: crawl_depth"
        );
        assert_eq!(
            back.crawl_duration_min(),
            preset.crawl_duration_min(),
            "{name}: crawl_duration_min"
        );
        assert_eq!(
            back.scan_duration_min(),
            preset.scan_duration_min(),
            "{name}: scan_duration_min"
        );
        assert_eq!(
            back.injectable_mask(),
            preset.injectable_mask(),
            "{name}: injectable_mask"
        );
        assert_eq!(back.rpc_mask(), preset.rpc_mask(), "{name}: rpc_mask");
        assert_eq!(
            back.ajax_spider(),
            preset.ajax_spider(),
            "{name}: ajax_spider"
        );
        assert_eq!(
            back.attack_strength(),
            preset.attack_strength(),
            "{name}: attack_strength"
        );
    }
}

#[test]
fn api_crawling_switches_and_custom_options_reach_engine_settings() {
    let mut panel = ScanConfigPanel::new(Mode::CrawlAndAudit);
    panel.apply(&ScanConfigPanel::custom_defaults());
    let opts = panel.config().options();
    assert!(opts.api_definitions && opts.wsdl && opts.graphql);
    assert!(opts.reads_wsdl());
    assert!(!opts.asks_graphql());
    assert!(opts.robots && opts.sitemap && opts.hidden_links && opts.click_all);
    assert_eq!(opts.max_locations, 1500);
    assert_eq!(opts.max_requests, 0);
    assert_eq!(opts.crawl_timeout_secs, -1);
    assert_eq!(opts.sitemap_max, 1000);
    assert!(opts.skips.as_ref().is_some_and(|s| !s.is_empty()));

    let off = Options {
        api_definitions: false,
        ..Options::default()
    };
    assert!(!off.reads_wsdl() && !off.asks_graphql());

    let mut partial = Options::default();
    partial.wsdl = false;
    partial.graphql = false;
    let base = panel.config();
    panel.apply(&base.with(&partial));
    let back = panel.config().options();
    assert!(!back.wsdl && !back.graphql && back.api_definitions);
    assert!(!back.reads_wsdl() && !back.asks_graphql());

    assert_eq!(timeout_of("", "0"), 0);
    assert_eq!(timeout_of("10", "45"), 45);

    let is = Skip {
        parameter: "Cookie".into(),
        match_type: "Is".into(),
        expression: "asp.net_sessionid".into(),
        all_tests: false,
    };
    assert_eq!(is.type_id(), 4);
    assert_eq!(is.regex(), r"(?i)\Qasp.net_sessionid\E");
    let rust_re = is
        .regex()
        .strip_prefix(r"(?i)\Q")
        .and_then(|s| s.strip_suffix(r"\E"))
        .map(|lit| format!("(?i)^{}$", regex::escape(lit)))
        .unwrap();
    let is_re = Regex::new(&rust_re).unwrap();
    assert!(is_re.is_match("ASP.NET_SessionId"));
    assert!(!is_re.is_match("aspXnet_sessionid"));

    let re = Skip {
        parameter: "XML attribute".into(),
        match_type: "Matches regex".into(),
        expression: "xmlns.*".into(),
        all_tests: true,
    };
    assert_eq!(re.type_id(), -1);
    assert!(
        Regex::new(&format!("^(?:{})$", re.regex()))
            .unwrap()
            .is_match("xmlns:soap")
    );

    let lim = Options {
        max_locations: 100,
        max_requests: 500,
        ..Options::default()
    };
    assert!(crawl_cap(&lim, 99, 499).is_none());
    assert!(
        crawl_cap(&lim, 100, 0)
            .unwrap()
            .contains("100 unique locations")
    );
    assert!(crawl_cap(&lim, 5, 500).unwrap().contains("500 requests"));
    assert!(crawl_cap(&Options::default(), 99999, 99999).is_none());

    assert_eq!(global_timeout_secs(120_000, 120_000), 120);
    assert_eq!(global_timeout_secs(15_000, 30_000), 30);
    assert_eq!(global_timeout_secs(i32::MAX, 30_000), 0);

    let locs = sitemap_locations(
        "<urlset><url><loc> http://a.test/one?a=1&amp;b=2 </loc></url><url><loc><![CDATA[http://a.test/two]]></loc></url><url><LOC>http://a.test/three</LOC></url></urlset>",
    );
    assert_eq!(
        locs,
        [
            "http://a.test/one?a=1&b=2",
            "http://a.test/two",
            "http://a.test/three"
        ]
    );
    assert!(sitemap_locations("not a map").is_empty());

    assert!(asks_for_wsdl("http://a.test/soap/calc?wsdl"));
    assert!(asks_for_wsdl("http://a.test/Service.svc?singleWsdl"));
    assert!(asks_for_wsdl("http://a.test/s?x=1&WSDL"));
    assert!(!asks_for_wsdl(
        "http://a.test/soap/calc?wsdl=c:/Windows/system.ini"
    ));
    assert!(!asks_for_wsdl("http://a.test/soap/calc.wsdl"));
    assert!(!asks_for_wsdl("http://a.test/page?q=wsdl"));
}

#[test]
fn wizard_draft_isolation_keeps_saved_preset_unchanged_until_confirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());
    let mut initial = ScanConfig::preset("Balanced");
    let mut opts = initial.options();
    opts.max_locations = 1500;
    initial = initial.with(&opts);
    store.save("Preset A", &initial).unwrap();

    let mut wizard = NewScanWizard::default();
    assert!(!wizard.started());
    assert_eq!(wizard.visible_steps(), &[WizardStep::ScanType]);

    wizard.choose_kind(ScanKind::CrawlAndAudit);
    assert_eq!(wizard.visible_steps(), &WizardStep::WEB_STEPS);
    wizard.urls_text = "https://target.example/".into();
    wizard
        .web_config
        .load_from_store(&store, "Preset A")
        .unwrap();

    // Mutate wizard draft and cancel: Preset A on disk remains intact.
    wizard.web_config.max_locations = "42".into();
    assert_eq!(wizard.web_config.config().options().max_locations, 42);
    assert_eq!(
        store.load("Preset A").unwrap().options().max_locations,
        1500
    );
    wizard.cancel();
    assert!(!wizard.started());
    assert_eq!(
        store.load("Preset A").unwrap().options().max_locations,
        1500
    );

    // Explicitly saving under existing name requires confirmation first.
    wizard.choose_kind(ScanKind::CrawlAndAudit);
    wizard
        .web_config
        .load_from_store(&store, "Preset A")
        .unwrap();
    wizard.web_config.max_locations = "42".into();
    assert_eq!(
        wizard.web_config.request_save(&store, "Preset A"),
        SaveOutcome::NeedsReplaceConfirmation("Preset A".into())
    );
    assert_eq!(
        store.load("Preset A").unwrap().options().max_locations,
        1500
    );
    wizard.web_config.confirm_replace(&store).unwrap();
    assert_eq!(store.load("Preset A").unwrap().options().max_locations, 42);

    // Confirming wizard returns an independent task configuration copy.
    let confirmed = wizard.confirm().unwrap();
    assert!(wizard.started());
    assert_eq!(confirmed.config.options().max_locations, 42);
}
