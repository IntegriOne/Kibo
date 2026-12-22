use kibo::engine::login_store::{LoginStore, Profile};
use std::fs;
use zeroize::Zeroizing;

fn test_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0x5Au8; 32])
}

#[test]
fn saved_credentials_and_recorded_logins_restrict_directory_and_file_permissions() {
    let home = tempfile::tempdir().unwrap();
    let mut store = LoginStore::for_home(home.path(), test_key());

    store
        .save(&Profile::Credentials {
            label: "admin login".into(),
            username: "alice".into(),
            password: "s3cr3t".into(),
        })
        .unwrap();
    store
        .save(&Profile::Recorded {
            label: "recorded flow".into(),
            script: "click(#go)".into(),
            status_url: "https://example.test/me".into(),
            confirmation_text: "Signed in".into(),
        })
        .unwrap();

    let dir = home.path().join(".kibo").join("library").join("login-rust");
    assert!(dir.is_dir());

    let files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files.len(), 2);
    assert!(!files.iter().any(|name| name.ends_with(".new")));

    // Encrypted storage never stores raw secrets in plaintext on disk.
    for file in &files {
        let bytes = fs::read(dir.join(file)).unwrap();
        assert!(!bytes.windows(6).any(|w| w == b"s3cr3t"));
        assert!(!bytes.windows(10).any(|w| w == b"click(#go)"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for file in &files {
            assert_eq!(
                fs::metadata(dir.join(file)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    assert_eq!(store.names().unwrap(), ["admin login", "recorded flow"]);
    match store.load("admin login").unwrap().unwrap() {
        Profile::Credentials {
            ref username,
            ref password,
            ..
        } => {
            assert_eq!(username, "alice");
            assert_eq!(password, "s3cr3t");
        }
        _ => panic!("expected credentials profile"),
    }
    match store.load("recorded flow").unwrap().unwrap() {
        Profile::Recorded { ref script, .. } => assert_eq!(script, "click(#go)"),
        _ => panic!("expected recorded profile"),
    }
}

#[test]
fn resaving_over_existing_login_file_updates_safely() {
    let home = tempfile::tempdir().unwrap();
    let mut store = LoginStore::for_home(home.path(), test_key());
    store
        .save(&Profile::Credentials {
            label: "legacy".into(),
            username: "bob".into(),
            password: "initial".into(),
        })
        .unwrap();
    store
        .save(&Profile::Credentials {
            label: "legacy".into(),
            username: "bob".into(),
            password: "updated".into(),
        })
        .unwrap();

    match store.load("legacy").unwrap().unwrap() {
        Profile::Credentials { ref password, .. } => assert_eq!(password, "updated"),
        _ => panic!("expected credentials profile"),
    }
}

#[test]
fn damaged_login_file_fails_cleanly_without_panicking() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".kibo").join("library").join("login-rust");
    fs::create_dir_all(&dir).unwrap();
    let hex_name = format!("{}.osl", hex::encode("damaged".as_bytes()));
    fs::write(dir.join(hex_name), b"not-an-osl-envelope").unwrap();

    let store = LoginStore::for_home(home.path(), test_key());
    assert!(store.load("damaged").is_err());
}
