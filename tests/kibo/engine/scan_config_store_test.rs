use kibo::engine::{
    scan_config::{INJECT_COOKIE, INJECT_QUERY, Options, RPC_JSON, ScanConfig, Skip, TierDials},
    scan_config_store::ScanConfigStore,
};
use std::{
    fs, io,
    time::{Duration, Instant},
};

#[test]
fn the_options_of_a_custom_configuration_are_saved_with_it() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());

    let opts = Options {
        robots: false,
        sitemap: true,
        hidden_links: false,
        click_all: true,
        user_agent: "Probe/1.0 (test)".into(),
        crawl_timeout_secs: 0,
        audit_timeout_secs: 45,
        max_locations: 1500,
        max_requests: 20000,
        skips: Some(vec![
            Skip {
                parameter: "Cookie".into(),
                match_type: "Is".into(),
                expression: "asp.net_sessionid".into(),
                all_tests: false,
            },
            Skip {
                parameter: "XML attribute".into(),
                match_type: "Matches regex".into(),
                expression: "xmlns.*".into(),
                all_tests: true,
            },
        ]),
        graphql_common: true,
        sitemap_max: 250,
        api_definitions: false,
        wsdl: true,
        graphql: false,
    };
    store
        .save("With options", &ScanConfig::preset("Fast").with(&opts))
        .unwrap();
    assert_eq!(store.load("With options").unwrap().options(), opts);

    store.save("Plain", &ScanConfig::preset("Fast")).unwrap();
    assert_eq!(store.load("Plain").unwrap().options(), Options::default());
}

#[test]
fn a_saved_configuration_loads_back_with_every_value_intact() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());

    let dials = TierDials {
        crawl_depth: 7,
        crawl_duration_min: 15,
        submit_forms: false,
        ajax_spider: true,
        ajax_max_duration_min: 20,
        ajax_max_depth: 4,
        ajax_max_states: 300,
        attack_strength: "HIGH".into(),
        alert_threshold: "LOW".into(),
        injectable_mask: INJECT_QUERY | INJECT_COOKIE,
        rpc_mask: RPC_JSON,
        delay_ms: 250,
        scan_duration_min: 90,
    };
    let cfg = ScanConfig::from_dials("mine", &dials, &Options::default());
    store.save("Night run", &cfg).unwrap();

    let back = store.load("Night run").unwrap();
    assert_eq!(back.name, "Night run");
    assert_eq!(back.crawl_depth(), 7);
    assert_eq!(back.crawl_duration_min(), 15);
    assert!(!back.submit_forms());
    assert!(back.ajax_spider());
    assert_eq!(back.ajax_max_duration_min(), 20);
    assert_eq!(back.ajax_max_depth(), 4);
    assert_eq!(back.ajax_max_states(), 300);
    assert_eq!(back.attack_strength(), "HIGH");
    assert_eq!(back.alert_threshold(), "LOW");
    assert_eq!(back.injectable_mask(), INJECT_QUERY | INJECT_COOKIE);
    assert_eq!(back.rpc_mask(), RPC_JSON);
    assert_eq!(back.delay_ms(), 250);
    assert_eq!(back.scan_duration_min(), 90);
}

#[test]
fn names_list_sorted_exist_and_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());

    store.save("beta", &ScanConfig::preset("Fast")).unwrap();
    store.save("alpha", &ScanConfig::preset("Deep")).unwrap();
    let names = store.names().unwrap();
    assert_eq!(names, vec!["alpha", "beta"]);
    assert!(store.exists("alpha"));
    assert!(store.delete("alpha").unwrap());
    assert!(!store.exists("alpha"));
}

#[test]
fn a_name_with_path_characters_cannot_escape_the_library_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());

    store
        .save("../escape/me", &ScanConfig::preset("Fast"))
        .unwrap();
    assert!(!tmp.path().join("escape").exists());
    assert!(store.exists("../escape/me"));
}

#[test]
fn a_damaged_configuration_file_is_refused_with_io_error() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());
    let dir = tmp.path().join(".kibo").join("scan-configs");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("Damaged.properties"), b"name=x\\u00zz\n").unwrap();

    let err = store.load("Damaged").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn a_damaged_count_of_skipped_parameters_does_not_keep_the_loader_busy() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ScanConfigStore::for_home(tmp.path());
    let dir = tmp.path().join(".kibo").join("scan-configs");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("Huge count.properties"),
        b"skips=2147483647\nskip.0=false\\tCookie\\tIs\\tsid\n",
    )
    .unwrap();

    let start = Instant::now();
    let loaded = store.load("Huge count").unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(
        loaded.options().skips,
        Some(vec![Skip {
            parameter: "Cookie".into(),
            match_type: "Is".into(),
            expression: "sid".into(),
            all_tests: false,
        }])
    );
}
