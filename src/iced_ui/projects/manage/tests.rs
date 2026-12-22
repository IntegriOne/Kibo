use super::*;
use kibo::websocket::FrameReview;
use tempfile::tempdir;

fn sample() -> Project {
    let mut p=Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://other.invalid/a"},"response":{"status":200}},
        {"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[
            {"type":"send","opcode":1,"data":"Hello"}]}
    ]}}"#).unwrap();
    p.scope
        .add("https://example.invalid/", false, false)
        .unwrap();
    p.entries[1].highlight = Some(kibo::core::Highlight::Blue);
    p.entries[1].annotation = Some(kibo::Annotation {
        notes: "Review".into(),
        ..Default::default()
    });
    p.set_frame_review(
        (1, 0),
        FrameReview {
            notes: "Keep".into(),
            highlighted: true,
            color: None,
        },
    );
    p.drafts.push("Independent text".into());
    p.draft_info.push(kibo::core::DraftInfo {
        name: "Archive".into(),
        source: Some(1),
        ..Default::default()
    });
    p.decoder_input = "Independent bytes".into();
    p.issues.push(Default::default());
    p.interactions.push(Default::default());
    p
}
#[test]
fn scoped_copy_remaps_frame_notes_and_omits_unlinked_data() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("copy.osrust");
    let p = sample();
    let opts = Options {
        scoped: true,
        ..Default::default()
    };
    opts.write(&p, &path).unwrap();
    let copy = Project::load(&path).unwrap();
    assert_eq!(copy.entries.len(), 1);
    assert_eq!(copy.entries[0].annotation.as_ref().unwrap().notes, "Review");
    assert_eq!(copy.entries[0].highlight, p.entries[1].highlight);
    assert_eq!(
        copy.frame_review((0, 0)).unwrap().highlight(),
        Some(kibo::core::Highlight::Yellow)
    );
    assert_eq!(copy.frame_review((0, 0)).unwrap().notes, "Keep");
    assert!(copy.scope.contains(&copy.entries[0].url));
    assert!(copy.drafts.is_empty() && copy.decoder_input.is_empty() && copy.draft_info.is_empty());
    assert!(copy.issues.is_empty() && copy.interactions.is_empty());
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.drafts.len(), 1);
    assert!(Options::default().write(&p, &path).is_err());
    assert_eq!(Project::load(&path).unwrap().entries.len(), 1);
}

#[test]
fn copy_options_keep_or_remove_associated_annotations() {
    let p = sample();
    let options = Options {
        notes: false,
        ..Default::default()
    };
    let without_notes = options.snapshot(&p);
    assert!(without_notes.entries[1].annotation.is_none());
    assert!(without_notes.entries[1].highlight.is_none());
    assert!(without_notes.frame_reviews.is_empty());
    assert_eq!(without_notes.entries[1].frames.len(), 1);
    let no_frames = Options {
        frames: false,
        ..Default::default()
    }
    .snapshot(&p);
    assert!(no_frames.entries[1].frames.is_empty());
    assert!(no_frames.frame_reviews.is_empty());
    assert!(no_frames.entries[1].annotation.is_some());
    let no_history = Options {
        history: false,
        ..Default::default()
    }
    .snapshot(&p);
    assert!(no_history.frame_reviews.is_empty());
    assert!(no_history.entries.is_empty());
    assert_eq!(no_history.drafts, p.drafts);
    assert_eq!(no_history.draft_info[0].name, "Archive");
    assert_eq!(no_history.draft_info[0].source, None);
    assert_eq!(no_frames.draft_info[0].source, Some(1));
    assert_eq!(no_history.findings_count(), 1);
}

#[test]
fn copy_without_history_keeps_repeater_targets_but_not_source_exchanges() {
    let mut original = sample();
    let request = "GET /offline HTTP/1.1\r\n\r\n";
    original.drafts = vec![request.into(), request.into()];
    original.draft_info = vec![
        kibo::core::DraftInfo {
            source: Some(0),
            ..Default::default()
        },
        kibo::core::DraftInfo {
            source: Some(0),
            target_origin: Some("https://configured.invalid:8443".into()),
            ..Default::default()
        },
    ];
    let folder = tempdir().unwrap();
    let path = folder.path().join("drafts-only.osrust");
    Options {
        history: false,
        ..Default::default()
    }
    .write(&original, &path)
    .unwrap();

    let copy = Project::load(&path).unwrap();
    assert!(copy.entries.is_empty());
    assert_eq!(copy.drafts, [request, request]);
    assert!(copy.draft_info.iter().all(|tab| tab.source.is_none()));
    assert_eq!(
        copy.draft_info[0].target_origin.as_deref(),
        Some("https://other.invalid")
    );
    assert_eq!(
        copy.draft_info[1].target_origin.as_deref(),
        Some("https://configured.invalid:8443")
    );
    assert_eq!(original.draft_info[0].source, Some(0));
    assert!(original.draft_info[0].target_origin.is_none());
}

#[test]
fn rename_checks_conflicts_and_keeps_unsaved_changes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("first.osrust");
    let existing = dir.path().join("taken.osrust");
    Project::default().create(&path).unwrap();
    std::fs::write(&existing, "Existing file").unwrap();
    let mut app = App {
        dirty: true,
        project: sample(),
        name: "first".into(),
        ..App::default()
    };
    app.projects.record(&path);
    let _ = app.update(M::Toggle(Popup::RenameProject));
    drop(app.view());
    for name in ["", "..", "../file", "folder\\file", "taken"] {
        let _ = app.update(send(A::Name(name.to_string())));
        let _ = app.update(send(A::Rename));
        assert!(path.is_file());
        assert!(!app.projects.manage.error.is_empty());
        assert_eq!(app.popup, Some(Popup::RenameProject));
    }
    assert_eq!(std::fs::read_to_string(existing).unwrap(), "Existing file");
    let _ = app.update(send(A::Name("second.osrust".into())));
    let _ = app.update(send(A::Rename));
    assert!(app.popup.is_none());
    assert_eq!(app.name, "second");
    assert!(!path.exists());
    let target = dir.path().join("second.osrust");
    assert_eq!(app.projects.current.as_ref(), Some(&target));
    assert!(Project::load(&target).unwrap().entries.is_empty());
    assert!(app.dirty);
    assert_eq!(app.project.entries.len(), 2);
    assert_eq!(app.projects.recent.entries.len(), 1);
    let _ = app.update(M::Toggle(Popup::CopyProject));
    drop(app.view());
    let _ = app.update(M::Dismiss);
    assert_eq!(app.projects.current.as_ref(), Some(&target));
}
