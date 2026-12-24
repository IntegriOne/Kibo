//! Real subprocess integration for the v1 extension worker.
//!
//! These tests launch the built Kibo binary with the fixed
//! `--extension-worker` argument and talk the framed JSON protocol over its
//! pipes. They do not open the UI or touch user extension profile storage.

use kibo::extensions::folder::{self, FolderState};
use kibo::extensions::protocol::ErrorCode;
use kibo::extensions::registry::{ExtensionRegistry, RegistryError, Status};
use kibo::extensions::supervisor::{WorkerErrorKind, WorkerHandle};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MANIFEST: &[u8] = include_bytes!("../examples/extensions/review-counter/manifest.json");

fn module() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (func (export "kibo_init") (result i32) i32.const 5)
            (func (export "kibo_update") (param i32 i32) (result i32)
                local.get 1
                i32.const 1
                i32.add))"#,
    )
    .unwrap()
}

fn package(wasm: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(folder::MANIFEST_NAME), MANIFEST).unwrap();
    fs::write(dir.path().join(folder::MODULE_NAME), wasm).unwrap();
    dir
}

fn snapshot(dir: &Path) -> folder::FolderSnapshot {
    let report = folder::inspect(dir);
    assert_eq!(report.state, FolderState::Ready, "{}", report.message);
    report.snapshot.expect("ready folders carry a snapshot")
}

fn kibo_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kibo"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_worker_runs_handshake_update_bad_value_and_shutdown() {
    let package = package(&module());
    let snapshot = snapshot(package.path());
    let program = kibo_program();
    let (handle, initial) = WorkerHandle::launch_with_program(&program, 3, &snapshot)
        .await
        .expect("worker should start and complete Load");
    assert_eq!(initial, 5);
    assert_eq!(handle.id(), "local.counter");
    assert_eq!(handle.generation(), 3);
    assert_eq!(handle.program(), program.as_path());
    assert!(handle.is_running().await);

    assert_eq!(handle.update(1, 41).await.unwrap(), 42);
    assert_eq!(handle.update(2, 0).await.unwrap(), 1);

    // 999_999 + 1 violates the 0..=999_999 contract and must be a recoverable
    // guest error: the worker process stays alive for the next event.
    let err = handle.update(1, 999_999).await.unwrap_err();
    assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::BadValue));
    assert_eq!(err.error_code(), Some(ErrorCode::BadValue));
    assert!(err.is_recoverable_guest());
    assert!(handle.is_running().await);
    assert_eq!(handle.update(3, 123).await.unwrap(), 124);

    handle.shutdown().await.unwrap();
    assert!(!handle.is_running().await);
    handle.shutdown().await.unwrap();

    let err = handle.update(1, 0).await.unwrap_err();
    assert_eq!(err.kind, WorkerErrorKind::Exited);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_worker_rejects_bad_abi_and_cancels_cleanly() {
    let program = kibo_program();

    // Valid Wasm header but missing the required v1 exports.
    let bad = package(b"\0asm\x01\0\0\0");
    let bad_snapshot = snapshot(bad.path());
    let err = WorkerHandle::launch_with_program(&program, 1, &bad_snapshot)
        .await
        .err()
        .expect("missing exports must fail Load");
    assert_eq!(err.kind, WorkerErrorKind::Guest(ErrorCode::Abi));
    assert!(!err.is_recoverable_guest());

    let good = package(&module());
    let good_snapshot = snapshot(good.path());
    let (handle, _) = WorkerHandle::launch_with_program(&program, 2, &good_snapshot)
        .await
        .unwrap();
    handle.cancel().await;
    assert!(!handle.is_running().await);
    handle.cancel().await;
    assert_eq!(
        handle.update(1, 0).await.unwrap_err().kind,
        WorkerErrorKind::Exited
    );

    let err = WorkerHandle::launch_with_program(
        Path::new("definitely-missing-kibo-worker-binary"),
        1,
        &good_snapshot,
    )
    .await
    .err()
    .expect("missing program must fail to spawn");
    assert_eq!(err.kind, WorkerErrorKind::Spawn);
}

fn manifest_with(id: &str, tab_id: &str, title: &str) -> Vec<u8> {
    String::from_utf8(MANIFEST.to_vec())
        .unwrap()
        .replace("local.counter", id)
        .replace("\"id\": \"reviews\"", &format!("\"id\": \"{tab_id}\""))
        .replace("\"title\": \"Reviews\"", &format!("\"title\": \"{title}\""))
        .into_bytes()
}

fn registry_snapshot(wasm: &[u8], manifest: &[u8]) -> (tempfile::TempDir, folder::FolderSnapshot) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(folder::MANIFEST_NAME), manifest).unwrap();
    fs::write(dir.path().join(folder::MODULE_NAME), wasm).unwrap();
    let snap = snapshot(dir.path());
    (dir, snap)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_load_update_disable_remove_with_real_worker() {
    let registry = Arc::new(ExtensionRegistry::with_program(Some(kibo_program())));
    // Event 3 returns an out-of-contract value so the host can observe a
    // recoverable guest error; events 1 and 2 add one to the current value.
    let registry_module = wat::parse_str(
        r#"(module
            (func (export "kibo_init") (result i32) i32.const 5)
            (func (export "kibo_update") (param i32 i32) (result i32)
                local.get 0
                i32.const 3
                i32.eq
                if (result i32)
                    i32.const 1000000
                else
                    local.get 1
                    i32.const 1
                    i32.add
                end))"#,
    )
    .unwrap();
    let (dir, snap) = registry_snapshot(&registry_module, MANIFEST);
    let key = registry.install(&snap).unwrap();
    assert_eq!(registry.entry(&key).unwrap().status, Status::Unloaded);
    assert!(registry.active_tabs().is_empty());
    assert_eq!(
        registry.begin_update(&key, 1).unwrap_err(),
        RegistryError::NotActive
    );

    let ticket = registry.begin_load(&key, &snap).unwrap();
    assert_eq!(registry.entry(&key).unwrap().status, Status::Loading);
    assert_eq!(
        registry.begin_load(&key, &snap).unwrap_err(),
        RegistryError::Busy
    );
    assert!(registry.active_tabs().is_empty());
    registry.perform_load(ticket, snap.clone()).await.unwrap();
    let entry = registry.entry(&key).unwrap();
    assert_eq!(entry.status, Status::Active);
    assert_eq!(entry.value, 5);
    let tabs = registry.active_tabs();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].title, "Reviews");
    assert_eq!(tabs[0].key, key);

    let update = registry.begin_update(&key, 1).unwrap();
    assert_eq!(update.current, 5);
    assert_eq!(
        registry.begin_update(&key, 1).unwrap_err(),
        RegistryError::Busy
    );
    assert_eq!(registry.perform_update(update).await.unwrap(), 6);
    assert_eq!(registry.entry(&key).unwrap().value, 6);
    assert_eq!(
        registry.begin_update(&key, 9).unwrap_err(),
        RegistryError::UnknownEvent(9)
    );

    // Recoverable guest error (event 3 returns 1_000_000) leaves the worker
    // active and keeps the last valid value.
    let update = registry.begin_update(&key, 3).unwrap();
    let err = registry.perform_update(update).await.unwrap_err();
    assert!(
        err.message().contains("bad-value"),
        "{}",
        err.message()
    );
    let entry = registry.entry(&key).unwrap();
    assert_eq!(entry.status, Status::Active);
    assert_eq!(entry.value, 6);
    assert!(entry.error.is_some());
    assert!(entry.diagnostics.iter().any(|d| d.kind == "update-error"));
    assert_eq!(
        registry
            .perform_update(registry.begin_update(&key, 2).unwrap())
            .await
            .unwrap(),
        7
    );

    registry.disable(&key).await.unwrap();
    let entry = registry.entry(&key).unwrap();
    assert_eq!(entry.status, Status::Unloaded);
    assert_eq!(entry.value, 0);
    assert!(registry.active_tabs().is_empty());
    assert_eq!(registry.entries().len(), 1);

    // Fresh Load uses a new generation and reruns init.
    let previous = entry.generation;
    let ticket = registry.begin_load(&key, &snap).unwrap();
    assert!(ticket.generation > previous);
    registry.perform_load(ticket, snap.clone()).await.unwrap();
    assert_eq!(registry.entry(&key).unwrap().value, 5);
    registry.remove(&key).await.unwrap();
    assert!(registry.entry(&key).is_none());
    assert!(registry.entries().is_empty());
    assert!(registry.active_tabs().is_empty());
    assert_eq!(registry.remove(&key).await.unwrap_err(), RegistryError::NotFound);

    // Removing leaves the folder on disk.
    assert!(dir.path().join(folder::MANIFEST_NAME).exists());
    assert!(dir.path().join(folder::MODULE_NAME).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_reload_failure_preserves_active_ui_and_state() {
    let registry = Arc::new(ExtensionRegistry::with_program(Some(kibo_program())));
    let (dir, snap) = registry_snapshot(&module(), MANIFEST);
    let key = registry.install(&snap).unwrap();
    let ticket = registry.begin_load(&key, &snap).unwrap();
    registry.perform_load(ticket, snap.clone()).await.unwrap();
    assert_eq!(
        registry
            .perform_update(registry.begin_update(&key, 1).unwrap())
            .await
            .unwrap(),
        6
    );
    let before = registry.entry(&key).unwrap();

    // Candidate with missing exports fails; old worker/UI and value survive.
    let bad_wasm = b"\0asm\x01\0\0\0";
    fs::write(dir.path().join(folder::MODULE_NAME), bad_wasm).unwrap();
    let bad_snap = snapshot(dir.path());
    let reload = registry.begin_reload(&key, &bad_snap).unwrap();
    assert_eq!(
        registry.begin_reload(&key, &bad_snap).unwrap_err(),
        RegistryError::ReloadLimit
    );
    let err = registry.perform_reload(reload, bad_snap).await.unwrap_err();
    assert!(err.message().contains("abi"), "{}", err.message());
    let after_fail = registry.entry(&key).unwrap();
    assert_eq!(after_fail.status, Status::Active);
    assert_eq!(after_fail.generation, before.generation);
    assert_eq!(after_fail.value, 6);
    assert_eq!(after_fail.reloading, None);
    assert!(after_fail.error.is_some());
    assert_eq!(registry.active_tabs().len(), 1);
    assert_eq!(
        registry
            .perform_update(registry.begin_update(&key, 1).unwrap())
            .await
            .unwrap(),
        7
    );

    // An identity change is rejected before reserving a generation.
    let identity_snap = {
        let other = tempfile::tempdir().unwrap();
        fs::write(
            other.path().join(folder::MANIFEST_NAME),
            manifest_with("local.counter", "other-tab", "Other"),
        )
        .unwrap();
        fs::write(other.path().join(folder::MODULE_NAME), module()).unwrap();
        snapshot(other.path())
    };
    assert_eq!(
        registry.begin_reload(&key, &identity_snap).unwrap_err(),
        RegistryError::ChangedIdentity
    );

    // A built-in title conflict is rejected while the old tab stays active.
    let conflicting = {
        let other = tempfile::tempdir().unwrap();
        fs::write(
            other.path().join(folder::MANIFEST_NAME),
            manifest_with("local.counter", "reviews", "Dashboard"),
        )
        .unwrap();
        fs::write(other.path().join(folder::MODULE_NAME), module()).unwrap();
        snapshot(other.path())
    };
    assert_eq!(
        registry.begin_reload(&key, &conflicting).unwrap_err(),
        RegistryError::TabTitleConflict("Dashboard".into())
    );

    // Valid candidate swaps generation while the host keeps its value.
    let kept_wasm = wat::parse_str(
        r#"(module
            (func (export "kibo_init") (result i32) i32.const 0)
            (func (export "kibo_update") (param i32 i32) (result i32)
                local.get 1))"#,
    )
    .unwrap();
    fs::write(dir.path().join(folder::MODULE_NAME), &kept_wasm).unwrap();
    let good_snap = snapshot(dir.path());
    let previous_generation = registry.entry(&key).unwrap().generation;
    assert_eq!(
        registry
            .perform_reload(
                registry.begin_reload(&key, &good_snap).unwrap(),
                good_snap.clone()
            )
            .await,
        Ok(())
    );
    let after = registry.entry(&key).unwrap();
    assert_eq!(after.status, Status::Active);
    assert!(after.generation > previous_generation);
    assert_eq!(after.value, 7);
    assert_eq!(after.error, None);
    assert_ne!(after.digest, before.digest);
    assert_eq!(
        registry
            .perform_update(registry.begin_update(&key, 1).unwrap())
            .await
            .unwrap(),
        7
    );

    registry.shutdown_all().await;
    assert!(registry.active_tabs().is_empty());
    assert_eq!(registry.entry(&key).unwrap().status, Status::Unloaded);
}
