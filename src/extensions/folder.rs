//! Bounded, read-only folder inspection for v1 extension packages.
//!
//! Only the two fixed names `manifest.json` and `module.wasm` are read. The
//! folder name is never used as identity. No file is executed and no build
//! tool is started during inspection.

use super::manifest::{MAX_MANIFEST_BYTES, Manifest};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const MAX_MODULE_BYTES: usize = 1024 * 1024;
pub const MANIFEST_NAME: &str = "manifest.json";
pub const MODULE_NAME: &str = "module.wasm";
const DIGEST_DOMAIN: &[u8] = b"kibo:folder:v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderState {
    /// Both files are present, valid and ready to be reviewed for Load.
    Ready,
    /// Manifest plus Cargo source but no built module.
    SourceProject,
    /// Only `module.wasm` (or unrelated files) without a manifest.
    MissingManifest,
    /// Valid manifest without `module.wasm` and without a source project.
    MissingModule,
    /// Empty directory.
    Empty,
    /// Directory directly contains subdirectories that look like extensions.
    ContainsExtensions,
    /// File system, size, type or manifest validation failure.
    Invalid,
}

impl FolderState {
    pub fn is_ready(&self) -> bool {
        *self == Self::Ready
    }

    pub fn summary(&self) -> &'static str {
        match self {
            Self::Ready => "Ready to load",
            Self::SourceProject => "Source project · Build required",
            Self::MissingManifest => "Missing manifest.json",
            Self::MissingModule => "Missing module.wasm",
            Self::Empty => "Folder is empty",
            Self::ContainsExtensions => "Choose one extension folder",
            Self::Invalid => "Not loadable",
        }
    }
}

/// Immutable bytes approved for activation by digest.
#[derive(Clone, Debug)]
pub struct FolderSnapshot {
    /// Canonical folder path for display/debugging only; never trusted for
    /// activation (the snapshot bytes are sent to the worker).
    pub folder: PathBuf,
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub wasm: Vec<u8>,
    pub digest: [u8; 32],
}

impl FolderSnapshot {
    pub fn digest_hex(&self) -> String {
        hex_bytes(&self.digest)
    }
}

/// Result of inspecting a user-selected folder.
#[derive(Clone, Debug)]
pub struct FolderInspection {
    pub folder: PathBuf,
    pub display_path: PathBuf,
    pub state: FolderState,
    /// Present when `state == Ready` (and can be built from the snapshot).
    pub snapshot: Option<FolderSnapshot>,
    /// Parsed manifest for a valid source project without a module.
    pub manifest: Option<Manifest>,
    pub has_source: bool,
    pub message: String,
}

impl FolderInspection {
    pub fn digest(&self) -> Option<&[u8; 32]> {
        self.snapshot.as_ref().map(|s| &s.digest)
    }

    pub fn digest_hex(&self) -> Option<String> {
        self.snapshot.as_ref().map(FolderSnapshot::digest_hex)
    }
}

/// Compute the approval digest from the raw manifest and module bytes.
pub fn digest(manifest: &[u8], wasm: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update([0u8]);
    hasher.update((manifest.len() as u64).to_le_bytes());
    hasher.update(manifest);
    hasher.update((wasm.len() as u64).to_le_bytes());
    hasher.update(wasm);
    hasher.finalize().into()
}

pub fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Inspect a local folder without panicking, blocking inside the caller's
/// managed I/O task. Never follows links for the fixed file names.
pub fn inspect(folder: &Path) -> FolderInspection {
    let display_path = fs::canonicalize(folder).unwrap_or_else(|_| folder.to_path_buf());
    let mut report = FolderInspection {
        folder: folder.to_path_buf(),
        display_path,
        state: FolderState::Invalid,
        snapshot: None,
        manifest: None,
        has_source: false,
        message: String::new(),
    };
    match inspect_inner(folder, &mut report) {
        Ok(()) => {}
        Err(message) => {
            report.state = FolderState::Invalid;
            report.snapshot = None;
            report.message = message;
        }
    }
    report
}

fn inspect_inner(folder: &Path, report: &mut FolderInspection) -> Result<(), String> {
    let dir_meta = fs::symlink_metadata(folder)
        .map_err(|e| format!("folder cannot be inspected: {e}"))?;
    check_regular_directory(&dir_meta, "folder")?;

    let manifest_path = folder.join(MANIFEST_NAME);
    let module_path = folder.join(MODULE_NAME);
    let manifest_entry = inspect_entry(&manifest_path, MANIFEST_NAME)?;
    let module_entry = inspect_entry(&module_path, MODULE_NAME)?;
    let has_source = looks_like_source(folder);
    report.has_source = has_source;

    match (manifest_entry, module_entry) {
        (Some(_), Some(_)) => {
            let manifest_bytes = read_bounded(&manifest_path, MANIFEST_NAME, MAX_MANIFEST_BYTES)?;
            let manifest = Manifest::parse(&manifest_bytes)
                .map_err(|e| format!("{MANIFEST_NAME}: {e}"))?;
            let wasm = read_bounded(&module_path, MODULE_NAME, MAX_MODULE_BYTES)?;
            check_wasm_header(&wasm)?;
            let digest = digest(&manifest_bytes, &wasm);
            let canonical_folder = fs::canonicalize(folder)
                .map_err(|e| format!("folder cannot be resolved: {e}"))?;
            ensure_inside(&canonical_folder, &manifest_path, MANIFEST_NAME)?;
            ensure_inside(&canonical_folder, &module_path, MODULE_NAME)?;
            report.message = if has_source {
                "Ready to load. Source files are present; rebuild after editing them.".into()
            } else {
                "Ready to load.".into()
            };
            report.manifest = Some(manifest.clone());
            report.snapshot = Some(FolderSnapshot {
                folder: canonical_folder,
                manifest,
                manifest_bytes,
                wasm,
                digest,
            });
            report.state = FolderState::Ready;
            Ok(())
        }
        (Some(_), None) => {
            let manifest_bytes = read_bounded(&manifest_path, MANIFEST_NAME, MAX_MANIFEST_BYTES)?;
            let manifest = Manifest::parse(&manifest_bytes)
                .map_err(|e| format!("{MANIFEST_NAME}: {e}"))?;
            report.manifest = Some(manifest);
            if has_source {
                report.state = FolderState::SourceProject;
                report.message =
                    "Source project · Build required. Build module.wasm before loading this folder."
                        .into();
            } else {
                report.state = FolderState::MissingModule;
                report.message = "Missing module.wasm in this folder.".into();
            }
            Ok(())
        }
        (None, Some(_)) => {
            report.state = FolderState::MissingManifest;
            report.message = "Missing manifest.json. Kibo does not guess names or permissions.".into();
            Ok(())
        }
        (None, None) => {
            let mut entries = fs::read_dir(folder)
                .map_err(|e| format!("folder cannot be read: {e}"))?
                .filter_map(|entry| entry.ok())
                .peekable();
            if entries.peek().is_none() {
                report.state = FolderState::Empty;
                report.message = "This folder is empty. Choose the extension folder.".into();
                return Ok(());
            }
            if contains_extension_child(entries) {
                report.state = FolderState::ContainsExtensions;
                report.message =
                    "This folder contains extension folders. Choose one extension folder directly."
                        .into();
            } else if has_source {
                report.state = FolderState::MissingManifest;
                report.message = "Missing manifest.json beside the source project.".into();
            } else {
                report.state = FolderState::MissingManifest;
                report.message = "Missing manifest.json and module.wasm.".into();
            }
            Ok(())
        }
    }
}

/// Returns whether a fixed entry exists. Missing is `None`; any link,
/// reparse point, directory or special file is rejected.
fn inspect_entry(path: &Path, name: &str) -> Result<Option<Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            reject_link_or_reparse(&meta, name)?;
            if !meta.is_file() {
                return Err(format!("{name} is not a regular file"));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{name} cannot be inspected: {e}")),
    }
}

fn check_regular_directory(meta: &Metadata, name: &str) -> Result<(), String> {
    reject_link_or_reparse(meta, name)?;
    if !meta.is_dir() {
        return Err(format!("{name} is not a directory"));
    }
    Ok(())
}

fn reject_link_or_reparse(meta: &Metadata, name: &str) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!("{name} is a symbolic link; choose a real folder/file"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "{name} is a reparse point or link; choose a local regular file"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(meta: &Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

fn read_bounded(path: &Path, name: &str, limit: usize) -> Result<Vec<u8>, String> {
    let before = fs::symlink_metadata(path).map_err(|e| format!("{name}: {e}"))?;
    reject_link_or_reparse(&before, name)?;
    if !before.is_file() {
        return Err(format!("{name} is not a regular file"));
    }
    let before_stamp = Stamp::of(&before);
    if before_stamp.len > limit as u64 {
        return Err(format!(
            "{name} is {} bytes; the limit is {} KiB",
            before_stamp.len,
            limit / 1024
        ));
    }
    let mut file = File::open(path).map_err(|e| format!("{name} cannot be opened: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("{name} metadata is unavailable: {e}"))?;
    reject_link_or_reparse(&opened, name)?;
    if !opened.is_file() || Stamp::of(&opened) != before_stamp {
        return Err(format!("{name} changed before it could be read; choose the folder again"));
    }
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    let mut limited = (&mut file).take(limit as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{name} cannot be read: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{name} exceeds the {} KiB limit", limit / 1024));
    }
    let after = fs::symlink_metadata(path).map_err(|e| format!("{name} disappeared while reading: {e}"))?;
    reject_link_or_reparse(&after, name)?;
    if !after.is_file() || Stamp::of(&after) != before_stamp {
        return Err(format!("{name} changed while it was being read; choose the folder again"));
    }
    Ok(bytes)
}

fn ensure_inside(canonical_folder: &Path, path: &Path, name: &str) -> Result<(), String> {
    let resolved = fs::canonicalize(path).map_err(|e| format!("{name} cannot be resolved: {e}"))?;
    if !resolved.starts_with(canonical_folder) || resolved.parent() != Some(canonical_folder) {
        return Err(format!("{name} points outside the selected folder"));
    }
    Ok(())
}

fn looks_like_source(folder: &Path) -> bool {
    let cargo = folder.join("Cargo.toml");
    let src = folder.join("src");
    match (fs::symlink_metadata(&cargo), fs::symlink_metadata(&src)) {
        (Ok(cargo_meta), Ok(src_meta)) => cargo_meta.is_file() && src_meta.is_dir(),
        _ => false,
    }
}

fn contains_extension_child(entries: impl Iterator<Item = fs::DirEntry>) -> bool {
    for entry in entries {
        let path = entry.path();
        let is_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        if !is_dir {
            continue;
        }
        if fs::symlink_metadata(path.join(MANIFEST_NAME)).is_ok() {
            return true;
        }
    }
    false
}

fn check_wasm_header(wasm: &[u8]) -> Result<(), String> {
    if wasm.is_empty() {
        return Err(format!("{MODULE_NAME} is empty"));
    }
    if wasm.len() < 8 || &wasm[..4] != b"\0asm" {
        return Err(format!("{MODULE_NAME} is not a WebAssembly binary"));
    }
    if wasm[4..8] != [1, 0, 0, 0] {
        return Err(format!("{MODULE_NAME} must be a WebAssembly version 1 module"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const MANIFEST: &[u8] = include_bytes!("../../examples/extensions/review-counter/manifest.json");

    fn wasm() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (func (export "kibo_init") (result i32) i32.const 0)
                (func (export "kibo_update") (param i32 i32) (result i32) local.get 1))"#,
        )
        .unwrap()
    }

    fn write(dir: &Path, name: &str, bytes: &[u8]) {
        fs::write(dir.join(name), bytes).unwrap();
    }

    fn ready_folder() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), MANIFEST_NAME, MANIFEST);
        write(dir.path(), MODULE_NAME, &wasm());
        dir
    }

    #[test]
    fn computes_the_documented_digest_layout() {
        let empty = digest(b"", b"");
        let expected: [u8; 32] = Sha256::digest(
            [b"kibo:folder:v1".as_slice(), &[0u8], &0u64.to_le_bytes(), &0u64.to_le_bytes()]
                .concat(),
        )
        .into();
        assert_eq!(empty, expected);
        assert_ne!(digest(MANIFEST, &wasm()), digest(MANIFEST, b""));
        assert_eq!(hex_bytes(&[0, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn inspects_ready_folder_and_snapshot_bytes() {
        let dir = ready_folder();
        // Trailing junk in the folder must not matter.
        write(dir.path(), "notes.txt", b"unrelated");
        let report = inspect(dir.path());
        assert_eq!(report.state, FolderState::Ready, "{}", report.message);
        assert!(report.message.starts_with("Ready to load"));
        let snapshot = report.snapshot.as_ref().unwrap();
        assert_eq!(snapshot.manifest.id, "local.counter");
        assert_eq!(snapshot.manifest_bytes, MANIFEST);
        assert_eq!(snapshot.wasm, wasm());
        assert_eq!(snapshot.digest, digest(MANIFEST, &wasm()));
        assert_eq!(report.digest_hex().unwrap(), hex_bytes(&snapshot.digest));
        assert!(report.folder.exists());
    }

    #[test]
    fn reports_source_project_wasm_only_empty_and_parent_folder() {
        let source = tempfile::tempdir().unwrap();
        write(source.path(), MANIFEST_NAME, MANIFEST);
        write(source.path(), "Cargo.toml", b"[package]");
        fs::create_dir(source.path().join("src")).unwrap();
        write(source.path(), "src/lib.rs", b"");
        let report = inspect(source.path());
        assert_eq!(report.state, FolderState::SourceProject);
        assert!(report.message.contains("Build required"));
        assert!(report.snapshot.is_none());
        assert_eq!(report.manifest.unwrap().id, "local.counter");

        let manifest_only = tempfile::tempdir().unwrap();
        write(manifest_only.path(), MANIFEST_NAME, MANIFEST);
        assert_eq!(inspect(manifest_only.path()).state, FolderState::MissingModule);

        let wasm_only = tempfile::tempdir().unwrap();
        write(wasm_only.path(), MODULE_NAME, &wasm());
        let report = inspect(wasm_only.path());
        assert_eq!(report.state, FolderState::MissingManifest);
        assert!(report.message.contains("Missing manifest.json"));

        let empty = tempfile::tempdir().unwrap();
        assert_eq!(inspect(empty.path()).state, FolderState::Empty);

        let parent = tempfile::tempdir().unwrap();
        let child = parent.path().join("review-counter");
        fs::create_dir(&child).unwrap();
        write(&child, MANIFEST_NAME, MANIFEST);
        write(&child, MODULE_NAME, &wasm());
        let report = inspect(parent.path());
        assert_eq!(report.state, FolderState::ContainsExtensions);
        assert!(report.snapshot.is_none());
    }

    #[test]
    fn rejects_invalid_manifest_wrong_size_header_and_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), MANIFEST_NAME, MANIFEST);
        write(dir.path(), MODULE_NAME, b"not wasm");
        let report = inspect(dir.path());
        assert_eq!(report.state, FolderState::Invalid);
        assert!(report.message.contains("module.wasm"), "{}", report.message);

        let bad_manifest = tempfile::tempdir().unwrap();
        write(bad_manifest.path(), MANIFEST_NAME, b"{\"format\":1,\"format\":1}");
        write(bad_manifest.path(), MODULE_NAME, &wasm());
        let report = inspect(bad_manifest.path());
        assert_eq!(report.state, FolderState::Invalid);
        assert!(report.message.contains("manifest.json"));

        let huge = tempfile::tempdir().unwrap();
        let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
        write(huge.path(), MANIFEST_NAME, &big);
        write(huge.path(), MODULE_NAME, &wasm());
        let report = inspect(huge.path());
        assert_eq!(report.state, FolderState::Invalid);
        assert!(report.message.contains("limit"), "{}", report.message);

        let huge_module = tempfile::tempdir().unwrap();
        write(huge_module.path(), MANIFEST_NAME, MANIFEST);
        let mut file = File::create(huge_module.path().join(MODULE_NAME)).unwrap();
        file.write_all(b"\0asm\x01\0\0\0").unwrap();
        file.set_len(MAX_MODULE_BYTES as u64 + 1).unwrap();
        let report = inspect(huge_module.path());
        assert_eq!(report.state, FolderState::Invalid);
        assert!(report.message.contains("module.wasm"), "{}", report.message);

        assert_eq!(inspect(Path::new("definitely-missing-kibo-dir")).state, FolderState::Invalid);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_links() {
        use std::os::unix::fs::symlink;
        let target = ready_folder();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), MANIFEST_NAME, MANIFEST);
        symlink(target.path().join(MODULE_NAME), dir.path().join(MODULE_NAME)).unwrap();
        let report = inspect(dir.path());
        assert_eq!(report.state, FolderState::Invalid);
        assert!(report.message.contains("symbolic link"), "{}", report.message);
    }
}
