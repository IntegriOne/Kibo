//! Source port of ui.RecentProjectsTest with RAM-only workspace verification.
use kibo::{Project, recent_projects};
use std::fs;
use tempfile::tempdir;

#[test]
fn escaping_and_special_paths_round_trip_without_sqlite() {
    for sample in [
        "plain",
        "a\tb",
        "a\nb",
        "a\r\nb",
        "C:\\temp\\new",
        "a\\tb",
        "ends\\",
        "",
    ] {
        let escaped = recent_projects::escape(sample);
        assert_eq!(recent_projects::unescape(&escaped), sample);
    }
    assert!(
        !recent_projects::escape("a\tb\nc\rd")
            .chars()
            .any(|c| matches!(c, '\t' | '\n' | '\r'))
    );

    let dir = tempdir().unwrap();
    #[cfg(unix)]
    let files = [
        dir.path().join("with\ttab.osuite"),
        dir.path().join("with\nline.osuite"),
        dir.path().join("plain.osuite"),
    ];
    #[cfg(not(unix))]
    let files = [
        dir.path().join("first\\nested").join("with_sub.osuite"),
        dir.path().join("second.osuite"),
        dir.path().join("plain.osuite"),
    ];
    for file in &files {
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        Project::default().save(file).unwrap();
    }
    recent_projects::record(dir.path(), "a", &files[0]).unwrap();
    recent_projects::record(dir.path(), "b", &files[1]).unwrap();
    recent_projects::record(dir.path(), "c", &files[2]).unwrap();

    let got = recent_projects::load(dir.path());
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].file, files[2]);
    assert_eq!(got[1].file, files[1]);
    assert_eq!(got[2].file, files[0]);
    assert_eq!(got[2].name, files[0].file_name().unwrap().to_string_lossy());
    assert!(
        fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}
