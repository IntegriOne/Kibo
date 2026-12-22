//! Source ports of ProjectObjectFilterTest and ProjectTrustTest without SQLite.
use kibo::{
    core::{
        private_files,
        project_object_filter::{self, FilterSite, SNAPSHOT_MAX_DEPTH, TOOL_STATE_MAX_BYTES},
        settings::{Preferences, Settings, Values},
        suite_context::SuiteContext,
    },
    state_io::{ALWAYS_TRUST, INSTALL_ID, TrustState},
};
use serde_json::json;
use std::{fs, sync::Arc};
use tempfile::tempdir;

#[test]
fn project_object_filter_allowlist_and_bounds_match_rust_contract() {
    assert!(project_object_filter::snapshot_allows(
        "opensuite.core.Scope"
    ));
    assert!(project_object_filter::snapshot_allows(
        "opentrap.core.Scope$Rule"
    ));
    assert!(project_object_filter::snapshot_allows(
        "[Lopentrap.core.HttpService;"
    ));
    assert!(!project_object_filter::snapshot_allows(
        "opentrap.core.ResourcePool"
    ));
    assert!(!project_object_filter::snapshot_allows("java.lang.Runtime"));
    assert!(!FilterSite::Snapshot.allows_class("L"));

    let mut deep = json!("bottom");
    for _ in 0..(SNAPSHOT_MAX_DEPTH + 4) {
        deep = json!([deep]);
    }
    assert!(project_object_filter::copy_for_snapshot(&deep).is_err());

    let oversized = json!({ "data": "a".repeat(TOOL_STATE_MAX_BYTES + 1) });
    assert!(project_object_filter::copy_for_snapshot(&oversized).is_err());
}

#[test]
fn per_document_trust_rejects_second_same_named_file_without_sqlite() {
    let dir = tempdir().unwrap();
    let dir_a = dir.path().join("a");
    let dir_b = dir.path().join("b");
    private_files::ensure_directory(&dir_a).unwrap();
    private_files::ensure_directory(&dir_b).unwrap();

    let file_a = dir_a.join("demo.osuite");
    let file_b = dir_b.join("demo.osuite");
    private_files::write_bytes(&file_a, b"demo-project-a").unwrap();
    private_files::write_bytes(&file_b, b"demo-project-b").unwrap();

    let ctx = SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap();
    ctx.settings.set_bool(ALWAYS_TRUST, false).unwrap();

    let trust = TrustState::default();
    let mut meta_b = Values::new();
    meta_b.insert("project.bodyCapKb".into(), "64".into());
    meta_b.insert("upstream.host".into(), "proxy.evil.invalid".into());
    meta_b.insert("upstream.overrideProject".into(), "true".into());
    meta_b.insert("rest.running".into(), "true".into());
    meta_b.insert(INSTALL_ID.into(), "other-install".into());

    // Approve file A only; opening same-named file B still requires its own decision.
    trust.trust_once(&file_a);
    assert!(trust.is_trusted(&ctx, Some(&file_a), &Values::new()));
    assert!(!trust.is_trusted(&ctx, Some(&file_b), &meta_b));

    let applied_trusted = trust.apply_settings(&ctx, Some(&file_b), &meta_b).unwrap();
    assert!(!applied_trusted);
    assert_eq!(ctx.settings.get("project.bodyCapKb", ""), "64");
    assert_eq!(ctx.settings.get("upstream.host", "unset"), "unset");
    assert_eq!(ctx.settings.get("rest.running", "unset"), "unset");
    assert!(
        fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}
