//! Source port of ui.AutoBackupTest, atomic save failure, and revision autosave without SQLite.
use kibo::{
    Project, auto_backup,
    core::{
        settings::{Preferences, Settings},
        suite_context::SuiteContext,
    },
    state_io::{self, AutosaveState},
};
use std::{fs, path::Path, sync::Arc, time::Duration};
use tempfile::tempdir;

#[test]
fn auto_backup_schedule_and_path_match_rust_contract_without_sqlite() {
    let settings = Settings::new(Preferences::default());
    assert!(!auto_backup::due(
        &settings,
        true,
        Duration::from_secs(100 * 60)
    ));

    settings.set_bool(auto_backup::AUTO, true).unwrap();
    settings.set_int(auto_backup::MINUTES, 10).unwrap();
    assert!(!auto_backup::due(
        &settings,
        false,
        Duration::from_secs(100 * 60)
    ));
    assert!(!auto_backup::due(
        &settings,
        true,
        Duration::from_secs(9 * 60)
    ));
    assert!(auto_backup::due(
        &settings,
        true,
        Duration::from_secs(10 * 60)
    ));

    settings.set_int(auto_backup::MINUTES, 0).unwrap();
    assert!(!auto_backup::due(&settings, true, Duration::from_secs(30)));
    assert!(auto_backup::due(&settings, true, Duration::from_secs(60)));
    assert_eq!(
        auto_backup::file_for(Path::new("/work/acme.osuite")),
        Path::new("/work/acme.osuite.bak")
    );
}

#[test]
fn failed_save_and_concurrent_revision_preserve_unsaved_state_and_existing_file() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("project.osrust");
    let initial = Project {
        drafts: vec!["revision 8".into()],
        ..Default::default()
    };
    initial.save(&target).unwrap();
    let before = fs::read(&target).unwrap();

    let ctx = SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap();
    ctx.set_project_file(Some(target.clone()));
    let mut autosave = AutosaveState::default();

    // Save revision 8, advance context to revision 9 before finish -> 9 stays unsaved.
    let (_, rev8) = autosave.begin(&ctx).unwrap();
    ctx.touch();
    assert_eq!(autosave.finish(true), Some(rev8));
    assert!(autosave.is_dirty(&ctx));

    // A save failure for revision 9 must keep unsaved state intact.
    assert!(autosave.begin(&ctx).is_some());
    assert!(autosave.finish(false).is_some());
    assert!(autosave.is_dirty(&ctx));

    // Overwriting a directory destination leaves no .saving file and preserves earlier bytes on disk.
    let blocked = dir.path().join("occupied.osuite");
    fs::create_dir(&blocked).unwrap();
    assert!(state_io::write_atomic_bytes(&blocked, b"ignored").is_err());
    assert!(!dir.path().join("occupied.osuite.saving").exists());
    assert_eq!(fs::read(&target).unwrap(), before);
    assert!(
        fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}
