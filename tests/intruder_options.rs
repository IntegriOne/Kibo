//! Port of `IntruderOptionsTest` and `AttackConfigTextTest`.

use kibo::intruder::{
    AttackType,
    attack_engine::{AttackOptions, PAYLOAD_KEPT, stored_payload},
    intruder_tool::{AttackTab, config_from, config_text},
    options_panel::OptionsPanel,
    response_grep::ResponseGrep,
};
use std::collections::BTreeMap;

#[test]
fn engine_options_carry_reference_defaults() {
    let panel = OptionsPanel::default();
    let opts = panel.to_attack_options();
    assert!(opts.update_content_length);
    assert!(opts.set_connection_header);
    assert_eq!(opts.retries, 3);
    assert_eq!(opts.retry_pause_ms, 2000);
    assert!(opts.store_requests && opts.store_responses);
    assert!(opts.baseline_request);
    assert!(!opts.dos_mode);
    assert!(!opts.auto_pause);
}

#[test]
fn long_payloads_shortened_and_save_to_project_off_by_default() {
    let opts = OptionsPanel::default().to_attack_options();
    assert!(!opts.store_full_payloads);
    assert!(!opts.save_to_project);
}

#[test]
fn stored_payload_truncates_only_when_full_is_false_and_payload_is_long() {
    let long_one = "x".repeat(PAYLOAD_KEPT + 50);
    assert_eq!(
        stored_payload(Some(&long_one), true).as_deref(),
        Some(long_one.as_str())
    );
    let cut = stored_payload(Some(&long_one), false).expect("truncated payload");
    assert_eq!(cut.chars().count(), PAYLOAD_KEPT + 1);
    assert!(cut.ends_with('…'));
    assert_eq!(
        stored_payload(Some("short"), false).as_deref(),
        Some("short")
    );
    assert_eq!(stored_payload(None, false), None);
}

#[test]
fn default_grep_match_list_matches_reference_markers() {
    let panel = OptionsPanel::default();
    let grep = panel.grep_expressions();
    assert!(grep.iter().any(|s| s == "error"));
    assert!(grep.iter().any(|s| s == "exception"));
    assert!(grep.iter().any(|s| s == "SQL"));
    assert!(grep.iter().any(|s| s == "ORA-"));
    assert!(grep.iter().any(|s| s == "not found"));
    assert!(grep.iter().any(|s| s == "stack"));
    assert!(grep.len() >= 15);
}

#[test]
fn redirections_connection_reuse_and_auto_pause_start_with_reference_defaults() {
    let panel = OptionsPanel::default();
    let opts = panel.to_attack_options();
    assert_eq!(opts.redirects, "never");
    assert!(!panel.follow_redirects());
    assert!(!opts.cookies_in_redirects);
    assert_eq!(opts.keep_alive, Some(true));
    assert!(opts.pause_expressions.is_empty());
    assert!(!opts.pause_regex && !opts.pause_case_sensitive);
}

#[test]
fn http2_preference_follows_project_unless_attack_overrides() {
    let mut panel = OptionsPanel::default();
    assert!(!panel.prefers_http2(Some(false)));
    assert!(panel.prefers_http2(Some(true)));
    assert!(panel.prefers_http2(None));

    panel.h2_override = true;
    panel.h2_default = false;
    assert!(!panel.prefers_http2(Some(true)));
}

#[test]
fn grep_match_flags_nothing_until_enabled() {
    let panel = OptionsPanel::default();
    assert_eq!(panel.build_grep().column_count(), 0);
    assert_eq!(ResponseGrep::none().column_count(), 0);
}

#[test]
fn fresh_attack_options_have_safe_defaults() {
    let opts = AttackOptions::default();
    assert_eq!(opts.retries, 0);
    assert_eq!(opts.retry_pause_ms, 2000);
    assert!(opts.update_content_length);
    assert!(!opts.dos_mode);
    assert!(!opts.store_full_payloads);
    assert!(!opts.save_to_project);
    assert!(!opts.baseline_request);
}

#[test]
fn attack_config_properties_roundtrip_handles_awkward_characters() {
    let mut config = BTreeMap::new();
    config.insert("attackType".to_owned(), "SNIPER".to_owned());
    config.insert("payloads/list".to_owned(), "one\ntwo\tthree".to_owned());
    config.insert(
        "settings/grep = match".to_owned(),
        "a=b:c # not a comment".to_owned(),
    );
    config.insert("settings/unicode".to_owned(), "§ café".to_owned());
    config.insert("pool/empty".to_owned(), String::new());

    let encoded = config_text(&config);
    let back = config_from(&encoded);
    assert_eq!(back, config);
}

#[test]
fn non_configuration_text_gives_empty_map() {
    assert!(config_from("").is_empty());
    assert!(config_from("# only a comment\n").is_empty());
    assert!(config_from("! another comment\n   \n").is_empty());
}

#[test]
fn attack_tab_config_export_import_preserves_target_and_positions() {
    let mut src = AttackTab::new("1");
    src.positions.attack_type = AttackType::ClusterBomb;
    src.payloads.sets[0].simple.items = vec!["alpha".into(), "beta".into()];
    src.options.retries_text = "5".into();
    src.options.save_to_project = true;
    let exported = src.export_config_text();

    let mut dst = AttackTab::new("2");
    dst.target.url = "https://keep.example:8443".into();
    dst.positions
        .set_marked_text("GET /keep?a=§1§&b=§2§ HTTP/1.1\r\n\r\n");
    assert!(dst.import_config_text(&exported));
    assert_eq!(dst.target.url, "https://keep.example:8443");
    assert_eq!(dst.positions.text, "GET /keep?a=§1§&b=§2§ HTTP/1.1\r\n\r\n");
    assert_eq!(dst.positions.attack_type, AttackType::ClusterBomb);
    assert_eq!(dst.payloads.sets[0].simple.items, vec!["alpha", "beta"]);
    assert_eq!(dst.options.retries_text, "5");
    assert!(dst.options.save_to_project);
}

#[test]
fn config_import_reports_unrecognized_fields_and_keeps_valid_tab_on_failure() {
    let mut tab = AttackTab::new("A");
    tab.target.url = "https://target.test:8443".into();
    tab.positions
        .set_marked_text("GET /items?id=§1§ HTTP/1.1\r\nHost: target.test\r\n\r\n");
    tab.payloads.sets[0].simple.items = vec!["10".into(), "20".into()];

    // Invalid config leaves tab untouched and surfaces invalid/unrecognized report.
    let bad_props = tab.import_config_detailed("# comment only\n");
    assert!(!bad_props.applied);
    assert_eq!(bad_props.invalid_sections, vec!["properties"]);
    let bad_json = tab.import_config_detailed("{bad_json");
    assert!(!bad_json.applied);
    assert_eq!(bad_json.invalid_sections, vec!["json"]);
    assert_eq!(tab.payloads.sets[0].simple.items, vec!["10", "20"]);

    // Partial import with unrecognized key & invalid subsection warns explicitly.
    let partial = tab.import_config_detailed(
        "attackType=PITCHFORK\nlegacyExtra=unsupported\nsettings/json={bad_json\n",
    );
    assert!(partial.applied);
    assert_eq!(tab.positions.attack_type, AttackType::Pitchfork);
    assert_eq!(partial.unrecognized_keys, vec!["legacyExtra"]);
    assert_eq!(partial.invalid_sections, vec!["settings/json"]);
    let warn = partial.warning().expect("warning expected");
    assert!(warn.contains("legacyExtra"));
    assert!(warn.contains("settings/json"));

    // Tab produces a valid AttackJobSpec ready for the sandboxed AttackEngine.
    assert!(tab.validate().is_empty());
    let spec = tab
        .build_job_spec(1, &[], Some(2), Default::default(), false)
        .expect("valid job spec");
    assert_eq!(spec.positions, 1);
    assert_eq!(
        spec.payloads_per_set,
        vec![vec!["10".to_owned(), "20".to_owned()]]
    );
}
