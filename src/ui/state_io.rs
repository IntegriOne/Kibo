//! Project save/restore policy, trust verification, and setting partitioning from ui.StateIO.
//! Legacy ObjectStream v6/v7 project decoding awaits the legacy archive reader during integration;
//! JSON workspace persistence remains separate under `core::workspace`.

use crate::core::{
    Result, project_options, read_local,
    settings::{Settings, Values},
    suite_context::SuiteContext,
};
use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub const EXT: &str = ".osuite";
pub const OLD_EXT: &str = ".otrap";
pub const INSTALL_ID: &str = "suite.installId";
pub const INSTALL_SECRET: &str = "suite.installSecret";
pub const ALWAYS_TRUST: &str = "startup.trustProjects";

const OVERRIDABLE: &[&str] = &["auth.", "upstream.", "socks.", "tls.client.", "oast."];
const PROJECT_SETTINGS: &[&str] = &[
    "project.",
    "scope.",
    "proxy.",
    "repeater.",
    "http.",
    "timeout.",
    "dns.",
    "tls.",
    "tasks.",
    "auth.",
    "upstream.",
    "socks.",
    "oast.",
    "browser.gpu",
    "browser.log",
];
const STAYS_HERE: &[&str] = &[
    "tls.ca.",
    "tls.java.",
    "proxy.intercept.",
    "repeater.introHidden",
    "browser.logFolder",
];

pub fn is_project_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(EXT) || lower.ends_with(OLD_EXT)
}

pub fn default_project_file_name() -> String {
    format!("project-{}{}", Local::now().format("%Y%m%d-%H%M%S"), EXT)
}

pub fn with_extension(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if is_project_name(name) {
        path.to_path_buf()
    } else {
        path.with_file_name(format!("{name}{EXT}"))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveOptions {
    pub in_scope_only: bool,
    pub tools: Option<HashSet<String>>,
    pub include_tasks: bool,
    pub keep_audit_bodies: bool,
    pub body_cap_bytes: usize,
}

impl SaveOptions {
    pub fn from_settings(ctx: &SuiteContext) -> Self {
        Self {
            in_scope_only: false,
            tools: None,
            include_tasks: true,
            keep_audit_bodies: project_options::keep_audit_bodies(&ctx.settings),
            body_cap_bytes: project_options::body_cap_bytes(&ctx.settings),
        }
    }
}

pub fn stays_here(key: &str) -> bool {
    if key == INSTALL_ID {
        return false;
    }
    if STAYS_HERE.iter().any(|prefix| key.starts_with(prefix)) {
        return true;
    }
    !PROJECT_SETTINGS
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// Extracts only the project settings whose override flags are active, excluding machine-local entries.
pub fn project_settings(all: &Values) -> Values {
    let mut out = BTreeMap::new();
    for (k, v) in all {
        if stays_here(k) {
            continue;
        }
        let overridden_off = OVERRIDABLE.iter().any(|prefix| {
            k.starts_with(prefix)
                && all
                    .get(&format!("{prefix}overrideProject"))
                    .map(String::as_str)
                    != Some("true")
        });
        if !overridden_off {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

pub fn harmless(saved: &Values) -> Values {
    let mut out = BTreeMap::new();
    for (k, v) in saved {
        if k.starts_with("project.")
            || k == project_options::LOG_OUT_OF_SCOPE
            || k == project_options::OUT_OF_SCOPE_CHOICE
            || k == project_options::SCOPE_ADVANCED
        {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

pub fn install_id(settings: &Settings) -> Result<String> {
    let existing = settings.get(INSTALL_ID, "");
    if !existing.is_empty() {
        return Ok(existing);
    }
    let id = fresh_hex(16)?;
    settings.set(INSTALL_ID, &id)?;
    Ok(id)
}

/// Computes an RFC 2104 HMAC-SHA256 authentication mark over sorted project settings.
pub fn mark(settings: &Settings, carried: &Values) -> Result<String> {
    let mut secret_hex = settings.get(INSTALL_SECRET, "");
    if secret_hex.is_empty() {
        secret_hex = fresh_hex(32)?;
        settings.set(INSTALL_SECRET, &secret_hex)?;
    }
    let secret = decode_hex(&secret_hex)?;
    let mut msg = Vec::new();
    for (k, v) in carried {
        if k == INSTALL_ID {
            continue;
        }
        for part in [k.as_str(), v.as_str()] {
            let bytes = part.as_bytes();
            msg.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            msg.extend_from_slice(bytes);
        }
    }
    let mac = hmac_sha256(&secret, &msg);
    Ok(format!("2:{}", encode_hex(&mac)))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Default)]
pub struct TrustState {
    trusted_once: Mutex<HashMap<PathBuf, Option<[u8; 32]>>>,
    before_project: Mutex<Option<HashMap<String, Option<String>>>>,
}

fn normalized_trust_path(file: &Path) -> PathBuf {
    fs::canonicalize(file)
        .or_else(|_| std::path::absolute(file))
        .unwrap_or_else(|_| file.to_path_buf())
}

fn document_digest(file: &Path) -> Option<[u8; 32]> {
    file.is_file()
        .then(|| {
            read_local(file)
                .ok()
                .map(|bytes| Sha256::digest(&bytes).into())
        })
        .flatten()
}

impl TrustState {
    /// Records a single-use trust decision bound to `file`'s resolved path and current content digest.
    pub fn trust_once(&self, file: &Path) {
        let key = normalized_trust_path(file);
        let digest = document_digest(&key);
        let mut map = self.trusted_once.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(key, digest);
    }

    /// Returns whether `saved` comes from a trusted origin or an unconsumed single-file approval.
    pub fn is_trusted(&self, ctx: &SuiteContext, opening: Option<&Path>, saved: &Values) -> bool {
        let once = opening.is_some_and(|path| {
            let key = normalized_trust_path(path);
            let approved = self
                .trusted_once
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            match approved {
                Some(Some(expected)) => {
                    document_digest(&key).is_some_and(|actual| constant_time_eq(&expected, &actual))
                }
                Some(None) => !key.is_file(),
                None => false,
            }
        });
        if once || ctx.settings.get_bool(ALWAYS_TRUST, true) {
            return true;
        }
        let Some(theirs) = saved.get(INSTALL_ID) else {
            return false;
        };
        let Ok(ours) = mark(&ctx.settings, saved) else {
            return false;
        };
        constant_time_eq(theirs.as_bytes(), ours.as_bytes())
    }

    pub fn remember_user_settings(&self, settings: &Settings) {
        let mut guard = self
            .before_project
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return;
        }
        let mut saved = HashMap::new();
        for key in settings.keys() {
            if project_key(&key) {
                let value = settings.snapshot().get(&key).cloned();
                saved.insert(key, value);
            }
        }
        *guard = Some(saved);
    }

    pub fn close_project(&self, settings: &Settings) -> Result<()> {
        let mut guard = self
            .before_project
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(previous) = guard.take() else {
            return Ok(());
        };
        for key in settings.keys() {
            if project_key(&key) && !previous.contains_key(&key) {
                settings.remove(&key)?;
            }
        }
        for (key, value) in previous {
            match value {
                None => settings.remove(&key)?,
                Some(old) => settings.set(&key, &old)?,
            }
        }
        Ok(())
    }

    pub fn apply_settings(
        &self,
        ctx: &SuiteContext,
        opening: Option<&Path>,
        saved: &Values,
    ) -> Result<bool> {
        self.remember_user_settings(&ctx.settings);
        let trusted = self.is_trusted(ctx, opening, saved);
        if trusted {
            let mut clean = project_settings(saved);
            clean.remove(INSTALL_ID);
            ctx.settings.restore(&clean)?;
        } else {
            ctx.settings.restore(&harmless(saved))?;
            ctx.alert(
                Some("suite"),
                "This project file was saved by another installation and is not trusted: only harmless scope and project metadata were applied.",
            );
        }
        let _ = install_id(&ctx.settings)?;
        Ok(trusted)
    }
}

fn project_key(key: &str) -> bool {
    key != INSTALL_ID && key != INSTALL_SECRET && !stays_here(key)
}

/// Persists native project snapshot JSON when writing `.osuite`-staged drafts without altering legacy legacy archives.
pub fn write_atomic_bytes(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.saving",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
    ));
    if let Some(parent) = tmp.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Err(err) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Tracks the session change stamp across background saves so failed or superseded
/// writes never clear unsaved state for newer edits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AutosaveState {
    saved_stamp: Option<u64>,
    in_flight: Option<u64>,
}

impl AutosaveState {
    /// Captures the target path and current change stamp before writing begins.
    pub fn begin(&mut self, ctx: &SuiteContext) -> Option<(PathBuf, u64)> {
        if self.in_flight.is_some() {
            return None;
        }
        let file = ctx.project_file()?;
        let stamp = ctx.change_stamp();
        if self.saved_stamp == Some(stamp) {
            return None;
        }
        self.in_flight = Some(stamp);
        Some((file, stamp))
    }

    /// Marks the captured revision as saved only when the write succeeds.
    pub fn finish(&mut self, succeeded: bool) -> Option<u64> {
        let stamp = self.in_flight.take()?;
        if succeeded {
            self.saved_stamp = Some(stamp);
        }
        Some(stamp)
    }

    /// Returns whether the context currently differs from the last successfully saved revision.
    pub fn is_dirty(&self, ctx: &SuiteContext) -> bool {
        self.saved_stamp != Some(ctx.change_stamp())
    }
}

/// Returns a contextual save state marker shared by background autosave loops.
pub fn save_project_snapshot(
    _ctx: &SuiteContext,
    _file: &Path,
    _options: &SaveOptions,
) -> Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "legacy v6/v7 binary archive encoding is deferred until integration",
    )
    .into())
}

pub fn save_before_restart(ctx: &SuiteContext, options: &SaveOptions) {
    let Some(file) = ctx.project_file() else {
        return;
    };
    if let Err(err) = save_project_snapshot(ctx, &file, options) {
        ctx.alert(
            Some("suite"),
            &format!("could not save project before restart: {err}"),
        );
    }
}

fn fresh_hex(byte_len: usize) -> io::Result<String> {
    let mut bytes = vec![0u8; byte_len];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let mut digest = hasher.finalize();
    let mut written = 0usize;
    let mut counter = 0u64;
    while written < byte_len {
        for &b in digest.as_slice() {
            if written >= byte_len {
                break;
            }
            bytes[written] = b;
            written += 1;
        }
        counter = counter.wrapping_add(1);
        let mut next = Sha256::new();
        next.update(digest);
        next.update(counter.to_le_bytes());
        digest = next.finalize();
    }
    Ok(encode_hex(&bytes))
}

fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn decode_hex(raw: &str) -> io::Result<Vec<u8>> {
    hex::decode(raw.trim()).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5Cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub type SharedTrust = Arc<TrustState>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::settings::Preferences;
    use tempfile::tempdir;

    fn test_ctx(path: Option<&Path>) -> SuiteContext {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let ctx = SuiteContext::new(settings).unwrap();
        ctx.set_project_file(path.map(Path::to_path_buf));
        ctx
    }

    #[test]
    fn autosave_keeps_newer_revision_and_failures_dirty() {
        // Arrange
        let dir = tempdir().unwrap();
        let file = dir.path().join("project.osuite");
        let ctx = test_ctx(Some(&file));
        let mut autosave = AutosaveState::default();
        assert!(autosave.is_dirty(&ctx));

        // Act: start saving initial stamp, then advance context before completion
        let (_, saving_stamp) = autosave.begin(&ctx).unwrap();
        ctx.touch();
        let newer_stamp = ctx.change_stamp();
        assert_ne!(saving_stamp, newer_stamp);
        assert_eq!(autosave.finish(true), Some(saving_stamp));

        // Assert: newer revision stays dirty
        assert!(autosave.is_dirty(&ctx));

        // Act: fail saving newer revision
        assert_eq!(autosave.begin(&ctx), Some((file, newer_stamp)));
        assert_eq!(autosave.finish(false), Some(newer_stamp));

        // Assert: failure preserves dirty state
        assert!(autosave.is_dirty(&ctx));

        // Act: retry succeeds with no further edits
        assert!(autosave.begin(&ctx).is_some());
        assert_eq!(autosave.finish(true), Some(newer_stamp));
        assert!(!autosave.is_dirty(&ctx));
    }

    #[test]
    fn write_atomic_bytes_preserves_existing_file_on_destination_error() {
        let dir = tempdir().unwrap();
        let existing_dir_as_target = dir.path().join("occupied.osuite");
        fs::create_dir(&existing_dir_as_target).unwrap();

        let err = write_atomic_bytes(&existing_dir_as_target, b"new bytes").unwrap_err();
        assert!(err.kind() != io::ErrorKind::NotFound);
        assert!(!dir.path().join("occupied.osuite.saving").exists());
        assert!(existing_dir_as_target.is_dir());
    }

    #[test]
    fn same_named_files_require_independent_trust_and_untrusted_blocks_active_settings() {
        // Arrange: two distinct files sharing the exact same filename "demo.osuite"
        let dir = tempdir().unwrap();
        let dir_first = dir.path().join("first");
        let dir_second = dir.path().join("second");
        fs::create_dir_all(&dir_first).unwrap();
        fs::create_dir_all(&dir_second).unwrap();
        let demo_one = dir_first.join("demo.osuite");
        let demo_two = dir_second.join("demo.osuite");
        fs::write(&demo_one, b"document-one").unwrap();
        fs::write(&demo_two, b"document-two").unwrap();

        let ctx = test_ctx(None);
        ctx.settings.set_bool(ALWAYS_TRUST, false).unwrap();
        let trust = TrustState::default();

        let mut saved_two = Values::new();
        saved_two.insert("project.bodyCapKb".into(), "128".into());
        saved_two.insert("proxy.logOutOfScope".into(), "false".into());
        saved_two.insert("upstream.host".into(), "attacker.invalid".into());
        saved_two.insert("upstream.overrideProject".into(), "true".into());
        saved_two.insert("tasks.autostart".into(), "true".into());
        saved_two.insert("rest.running".into(), "true".into());
        saved_two.insert(INSTALL_ID.into(), "foreign-mark".into());

        // Act: approve only the first demo.osuite, then inspect and open the second demo.osuite
        trust.trust_once(&demo_one);
        assert!(trust.is_trusted(&ctx, Some(&demo_one), &Values::new()));

        let second_trusted = trust
            .apply_settings(&ctx, Some(&demo_two), &saved_two)
            .unwrap();

        // Assert: second file must still be untrusted and only harmless metadata applied
        assert!(!second_trusted);
        assert_eq!(ctx.settings.get("project.bodyCapKb", ""), "128");
        assert_eq!(ctx.settings.get("proxy.logOutOfScope", ""), "false");
        assert_eq!(ctx.settings.get("upstream.host", "unset"), "unset");
        assert_eq!(ctx.settings.get("tasks.autostart", "unset"), "unset");
        assert_eq!(ctx.settings.get("rest.running", "unset"), "unset");
    }

    #[test]
    fn document_modification_or_mark_forgery_revokes_trust_and_close_restores_user_settings() {
        let dir = tempdir().unwrap();
        let doc = dir.path().join("demo.osuite");
        fs::write(&doc, b"approved-content").unwrap();

        let ctx = test_ctx(None);
        ctx.settings.set_bool(ALWAYS_TRUST, false).unwrap();
        let trust = TrustState::default();

        // Overwriting the approved document invalidates its prior approval.
        trust.trust_once(&doc);
        fs::write(&doc, b"tampered-content").unwrap();
        assert!(!trust.is_trusted(&ctx, Some(&doc), &Values::new()));

        // Valid HMAC mark is accepted, while altered values or bare install id fail.
        let mut ours = Values::new();
        ours.insert("proxy.listeners".into(), "127.0.0.1:8080".into());
        let signed = mark(&ctx.settings, &ours).unwrap();
        ours.insert(INSTALL_ID.into(), signed);
        assert!(trust.is_trusted(&ctx, None, &ours));

        let mut forged = ours.clone();
        forged.insert("proxy.listeners".into(), "0.0.0.0:8080".into());
        assert!(!trust.is_trusted(&ctx, None, &forged));

        let mut bare = Values::new();
        bare.insert(INSTALL_ID.into(), install_id(&ctx.settings).unwrap());
        assert!(!trust.is_trusted(&ctx, None, &bare));

        // close_project restores prior user project settings.
        ctx.settings.set("project.bodyCapKb", "10").unwrap();
        ctx.settings.set("ui.theme", "mine").unwrap();
        let mut incoming = Values::new();
        incoming.insert("project.bodyCapKb".into(), "99".into());
        incoming.insert("timeout.connect".into(), "45".into());
        incoming.insert(INSTALL_ID.into(), "foreign".into());
        let _ = trust.apply_settings(&ctx, None, &incoming).unwrap();
        assert_eq!(ctx.settings.get("project.bodyCapKb", ""), "99");
        trust.close_project(&ctx.settings).unwrap();
        assert_eq!(ctx.settings.get("project.bodyCapKb", ""), "10");
        assert_eq!(ctx.settings.get("ui.theme", ""), "mine");
    }
}
