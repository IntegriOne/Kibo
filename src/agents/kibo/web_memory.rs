//! Project-scoped full HTTP exchange + JavaScript asset store (`<home.project>/memory/web/`).
//!
//! Separate from compact target graph memory (`.kmem.lz4`):
//! - Content-addressed blobs (`KWB1`) under `blobs/sha256/<2>/<64>` compressed with LZ4.
//! - Per-target metadata manifests (`KWM1`) under `targets/<target_key>.web.json.lz4`.
//! - Written strictly via [`crate::core::private_files`] (atomic, symlink-safe, 0700/0600).
//! - Bounded read/search/extract APIs keep large bodies out of LLM context windows.

use super::journal::sha256_hex;
use super::recon_probe;
use super::target_memory::{now_unix_secs, sanitize_target_key};
use super::web_assets::{
    FetchUrlClass, FetchUrlResolved, classify_fetch_url, extract_html_scripts,
    extract_nested_script_urls, extract_source_map_urls, is_html_response, is_js_response,
    is_source_map_response, resolve_and_classify_fetch_url,
};
use crate::core::http_client::{
    BodyState, DecodeError, Limits, ReadOptions, decode_body, read_response,
    send_http1_pinned_bounded,
};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::private_files;
use crate::core::resource_pool;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use url::Url;

pub const WEB_SCHEMA_VERSION: u32 = 1;
/// Safety cap against OOM / decompression bombs when loading a single manifest.
pub const MAX_WEB_MANIFEST_BYTES: usize = 128 * 1024 * 1024;
/// Safety cap against OOM / decompression bombs for a single blob (64 MiB).
pub const MAX_WEB_BLOB_BYTES: usize = 64 * 1024 * 1024;
/// Uncapped per-target storage (`u64::MAX` = no artificial quota limiter).
pub const MAX_WEB_TARGET_BYTES: u64 = u64::MAX;
/// Uncapped exchange count per target (`usize::MAX` = no artificial limiter).
pub const MAX_WEB_EXCHANGES_PER_TARGET: usize = usize::MAX;
/// Uncapped asset count per target (`usize::MAX` = no artificial limiter).
pub const MAX_WEB_ASSETS_PER_TARGET: usize = usize::MAX;
/// Uncapped reference count per target (`usize::MAX` = no artificial limiter).
pub const MAX_WEB_REFS_PER_TARGET: usize = usize::MAX;
/// Uncapped assets per `fetch_web_assets` call (`usize::MAX` = collect all in one call).
pub const MAX_WEB_FETCH_ASSETS_PER_CALL: usize = usize::MAX;
pub const MAX_WEB_FETCH_CONCURRENCY: usize = 8;
const MAX_WEB_FETCH_PER_HOST: usize = 4;
const MAX_WEB_FETCH_WAVE: usize = 32;
pub const MAX_WEB_FETCH_DEPTH: u8 = 4;

const BLOB_MAGIC: &[u8; 4] = b"KWB1";
const BLOB_FLAG_LZ4: u8 = 1;
const MANIFEST_MAGIC: &[u8; 4] = b"KWM1";
const MANIFEST_EXT: &str = ".web.json.lz4";
const HEADER_LEN: usize = 16;

const DEFAULT_SEARCH_SCAN_BYTES: usize = 256 * 1024 * 1024;
const HARD_SEARCH_SCAN_BYTES: usize = 1024 * 1024 * 1024;
const EXTRACT_ROUTES_MAX_ASSETS: usize = 500;
const MAX_REGEX_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// Reference to a content-addressed blob (or metadata-only record when unstored).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256: Option<String>,
    pub len: u64,
    pub stored: bool,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Captured full HTTP request/response metadata record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebExchange {
    pub id: u64,
    pub source: String,
    pub source_key: String,
    pub captured_at: u64,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub request: BlobRef,
    pub response: Option<BlobRef>,
}

/// Captured JavaScript (or optional source map) asset record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAsset {
    pub id: u64,
    pub url: String,
    pub final_url: String,
    pub kind: String,
    pub discovery: String,
    pub host_scope: String,
    pub source: String,
    pub inline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exchange_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_asset_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub fetched_at: u64,
    pub blob: BlobRef,
}

/// Discovered external script/chunk/source-map reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRef {
    pub id: u64,
    pub url: String,
    pub host_scope: String,
    pub discovery: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exchange_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_asset_id: Option<u64>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub first_seen_at: u64,
    pub last_attempt_at: Option<u64>,
}

/// Per-target web memory manifest (`targets/<target_key>.web.json.lz4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub revision: u64,
    pub target: String,
    pub target_key: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub history_watermark: u64,
    pub next_exchange_id: u64,
    pub next_asset_id: u64,
    pub next_ref_id: u64,
    pub exchanges: Vec<WebExchange>,
    pub assets: Vec<WebAsset>,
    pub refs: Vec<WebRef>,
    #[serde(default)]
    pub extracted_exchange_ids: BTreeSet<u64>,
}

impl WebManifest {
    pub fn new(target: &str, now_ts: u64) -> Result<Self, String> {
        let key = sanitize_target_key(target)?;
        Ok(Self {
            schema_version: WEB_SCHEMA_VERSION,
            revision: 0,
            target: key.clone(),
            target_key: key,
            created_at: now_ts,
            updated_at: now_ts,
            history_watermark: 0,
            next_exchange_id: 1,
            next_asset_id: 1,
            next_ref_id: 1,
            exchanges: Vec::new(),
            assets: Vec::new(),
            refs: Vec::new(),
            extracted_exchange_ids: BTreeSet::new(),
        })
    }

    /// Total logical uncompressed bytes of unique blobs referenced by this manifest.
    pub fn logical_referenced_bytes(&self) -> (u64, usize) {
        let mut unique: std::collections::HashMap<&str, u64> = std::collections::HashMap::with_capacity(
            self.exchanges.len().saturating_mul(2).saturating_add(self.assets.len()),
        );
        for ex in &self.exchanges {
            if ex.request.stored
                && let Some(ref h) = ex.request.sha256
            {
                unique.entry(h.as_str()).or_insert(ex.request.len);
            }
            if let Some(ref resp) = ex.response
                && resp.stored
                && let Some(ref h) = resp.sha256
            {
                unique.entry(h.as_str()).or_insert(resp.len);
            }
        }
        for asset in &self.assets {
            if asset.blob.stored
                && let Some(ref h) = asset.blob.sha256
            {
                unique.entry(h.as_str()).or_insert(asset.blob.len);
            }
        }
        let total = unique.values().fold(0u64, |acc, &v| acc.saturating_add(v));
        (total, unique.len())
    }

    /// Returns whether adding a batch of blobs fits within `MAX_WEB_TARGET_BYTES`
    /// without double-counting already-stored hashes or crossing the cap mid-exchange.
    fn fits_quota_batch(&self, additions: &BTreeMap<&str, u64>) -> bool {
        if MAX_WEB_TARGET_BYTES == u64::MAX {
            return true;
        }
        let (mut used, _) = self.logical_referenced_bytes();
        let mut known: BTreeSet<&str> = BTreeSet::new();
        for ex in &self.exchanges {
            if ex.request.stored
                && let Some(ref h) = ex.request.sha256
            {
                known.insert(h.as_str());
            }
            if let Some(ref r) = ex.response
                && r.stored
                && let Some(ref h) = r.sha256
            {
                known.insert(h.as_str());
            }
        }
        for a in &self.assets {
            if a.blob.stored
                && let Some(ref h) = a.blob.sha256
            {
                known.insert(h.as_str());
            }
        }
        for (&sha, &len) in additions {
            if known.insert(sha) {
                used = used.saturating_add(len);
                if used > MAX_WEB_TARGET_BYTES {
                    return false;
                }
            }
        }
        used <= MAX_WEB_TARGET_BYTES
    }

    /// Returns whether adding a blob of `(sha256, len)` stays within `MAX_WEB_TARGET_BYTES`.
    fn fits_quota(&self, sha256: &str, len: u64) -> bool {
        let mut m = BTreeMap::new();
        m.insert(sha256, len);
        self.fits_quota_batch(&m)
    }

    pub fn exchange_ref(&self, id: u64) -> String {
        format!("web:{}/ex/{id}", self.target_key)
    }

    pub fn asset_ref(&self, id: u64, line: Option<usize>) -> String {
        match line {
            Some(l) => format!("web:{}/asset/{id}#L{l}", self.target_key),
            None => format!("web:{}/asset/{id}", self.target_key),
        }
    }

    pub fn stats_json(&self) -> Value {
        let (logical_bytes, blob_count) = self.logical_referenced_bytes();
        let exchanges_without_response = self
            .exchanges
            .iter()
            .filter(|e| e.response.is_none())
            .count();
        let mut js = 0usize;
        let mut source_map = 0usize;
        let mut json_assets = 0usize;
        let mut inline = 0usize;
        for a in &self.assets {
            match a.kind.as_str() {
                "js" => js += 1,
                "source_map" => source_map += 1,
                "json" => json_assets += 1,
                _ => {}
            }
            if a.inline {
                inline += 1;
            }
        }
        let mut refs_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &self.refs {
            *refs_counts.entry(r.status.as_str()).or_insert(0) += 1;
        }
        let last_capture_at = self
            .exchanges
            .iter()
            .map(|e| e.captured_at)
            .chain(self.assets.iter().map(|a| a.fetched_at))
            .max();
        json!({
            "target": self.target_key,
            "schema_version": self.schema_version,
            "updated_at": self.updated_at,
            "history_watermark": self.history_watermark,
            "exchanges": self.exchanges.len(),
            "exchanges_without_response": exchanges_without_response,
            "assets": {
                "total": self.assets.len(),
                "js": js,
                "source_map": source_map,
                "json": json_assets,
                "inline": inline,
            },
            "refs": {
                "total": self.refs.len(),
                "pending": refs_counts.get("pending").copied().unwrap_or(0),
                "captured": refs_counts.get("captured").copied().unwrap_or(0),
                "failed": refs_counts.get("failed").copied().unwrap_or(0),
                "skipped_policy": refs_counts.get("skipped_policy").copied().unwrap_or(0),
                "skipped_ssrf": refs_counts.get("skipped_ssrf").copied().unwrap_or(0),
                "skipped_content_type": refs_counts.get("skipped_content_type").copied().unwrap_or(0),
                "oversize": refs_counts.get("oversize").copied().unwrap_or(0),
            },
            "bytes": {
                "logical_referenced": logical_bytes,
                "blob_count": blob_count,
            },
            "limits": {
                "max_blob_bytes": MAX_WEB_BLOB_BYTES,
                "max_manifest_bytes": MAX_WEB_MANIFEST_BYTES,
                "max_target_bytes": if MAX_WEB_TARGET_BYTES == u64::MAX { Value::Null } else { json!(MAX_WEB_TARGET_BYTES) },
                "quota_unlimited": MAX_WEB_TARGET_BYTES == u64::MAX,
                "max_exchanges": if MAX_WEB_EXCHANGES_PER_TARGET == usize::MAX { Value::Null } else { json!(MAX_WEB_EXCHANGES_PER_TARGET) },
                "max_assets": if MAX_WEB_ASSETS_PER_TARGET == usize::MAX { Value::Null } else { json!(MAX_WEB_ASSETS_PER_TARGET) },
                "max_refs": if MAX_WEB_REFS_PER_TARGET == usize::MAX { Value::Null } else { json!(MAX_WEB_REFS_PER_TARGET) },
            },
            "last_capture_at": last_capture_at,
        })
    }
}

fn is_valid_sha256(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn targets_dir(root: &Path) -> PathBuf {
    root.join("targets")
}

fn manifest_path(root: &Path, target_key: &str) -> PathBuf {
    targets_dir(root).join(format!("{target_key}{MANIFEST_EXT}"))
}

fn blob_path(root: &Path, sha256: &str) -> Result<PathBuf, String> {
    if !is_valid_sha256(sha256) {
        return Err("Invalid blob sha256 digest".into());
    }
    let lc = sha256.to_ascii_lowercase();
    Ok(root.join("blobs").join("sha256").join(&lc[..2]).join(lc))
}

fn ensure_web_root(root: &Path) -> Result<(), String> {
    private_files::ensure_directory(root).map_err(|e| format!("create web memory root: {e}"))?;
    private_files::ensure_directory(&targets_dir(root))
        .map_err(|e| format!("create web targets dir: {e}"))?;
    private_files::ensure_directory(&root.join("blobs").join("sha256"))
        .map_err(|e| format!("create web blobs dir: {e}"))?;
    Ok(())
}

/// Stores raw bytes under `blobs/sha256/<2>/<64>` using `KWB1` LZ4 framing.
/// Skips rewriting when the blob already exists on disk.
pub fn store_blob(root: &Path, raw: &[u8]) -> Result<(String, u64), String> {
    if raw.len() > MAX_WEB_BLOB_BYTES {
        return Err("blob_too_large".into());
    }
    let digest = sha256_hex(raw);
    let path = blob_path(root, &digest)?;
    if path.exists() {
        return Ok((digest, raw.len() as u64));
    }
    let framed = encode_blob_framed(raw);
    write_encoded_blob_if_missing(&path, &framed)?;
    Ok((digest, raw.len() as u64))
}

fn encode_blob_framed(raw: &[u8]) -> Vec<u8> {
    let compressed = lz4_flex::block::compress(raw);
    let (flags, payload): (u8, &[u8]) = if compressed.len() < raw.len() {
        (BLOB_FLAG_LZ4, &compressed)
    } else {
        (0, raw)
    };
    let mut framed = Vec::with_capacity(HEADER_LEN + payload.len());
    framed.extend_from_slice(BLOB_MAGIC);
    framed.push(flags);
    framed.extend_from_slice(&[0u8; 3]);
    framed.extend_from_slice(&(raw.len() as u64).to_le_bytes());
    framed.extend_from_slice(payload);
    framed
}

fn write_encoded_blob_if_missing(path: &Path, framed: &[u8]) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.is_dir()
    {
        private_files::ensure_directory(parent).map_err(|e| format!("create blob shard dir: {e}"))?;
    }
    private_files::write_bytes(path, framed).map_err(|e| format!("write web blob: {e}"))
}

/// Writes unique `(sha256, framed_bytes)` blobs in parallel using bounded worker threads.
/// Deduplicating by `sha256` guarantees two threads never race on the same shard path.
fn write_unique_blobs_parallel(root: &Path, blobs: Vec<(String, Vec<u8>)>) -> Result<(), String> {
    if blobs.is_empty() {
        return Ok(());
    }
    let mut unique: HashMap<String, Vec<u8>> = HashMap::with_capacity(blobs.len());
    for (sha, framed) in blobs {
        unique.entry(sha).or_insert(framed);
    }
    let mut pending: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(unique.len());
    for (sha, framed) in unique {
        let path = blob_path(root, &sha)?;
        if !path.exists() {
            pending.push((path, framed));
        }
    }
    if pending.is_empty() {
        return Ok(());
    }
    if pending.len() < 4 {
        for (path, framed) in &pending {
            write_encoded_blob_if_missing(path, framed)?;
        }
        return Ok(());
    }
    let workers = resource_pool::clamp_worker_threads(pending.len()).min(8);
    let queue = Mutex::new(pending.into_iter());
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let run_worker = || {
        loop {
            if first_err.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                break;
            }
            let next = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
            let Some((path, framed)) = next else {
                break;
            };
            if let Err(err) = write_encoded_blob_if_missing(&path, &framed) {
                let mut slot = first_err.lock().unwrap_or_else(|e| e.into_inner());
                if slot.is_none() {
                    *slot = Some(err);
                }
                break;
            }
        }
    };
    std::thread::scope(|s| {
        for wid in 0..workers.saturating_sub(1) {
            let _ = resource_pool::spawn_managed_scoped(
                s,
                resource_pool::ThreadClass::Io,
                format!("kibo-web-blob-write-{wid}"),
                run_worker,
            );
        }
        run_worker();
    });
    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    Ok(())
}

/// Reads and SHA-256 verifies a `KWB1` content-addressed blob.
pub fn read_blob(root: &Path, sha256: &str) -> Result<Vec<u8>, String> {
    let path = blob_path(root, sha256)?;
    let framed = fs::read(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Blob not found".into()
        } else {
            format!("read web blob: {e}")
        }
    })?;
    if framed.len() < HEADER_LEN || &framed[..4] != BLOB_MAGIC {
        return Err("Corrupt blob".into());
    }
    let flags = framed[4];
    if flags & !BLOB_FLAG_LZ4 != 0 || framed[5..8] != [0, 0, 0] {
        return Err("Corrupt blob".into());
    }
    let raw_len = u64::from_le_bytes(
        framed[8..16]
            .try_into()
            .map_err(|_| "Corrupt blob".to_owned())?,
    );
    if raw_len > MAX_WEB_BLOB_BYTES as u64 {
        return Err("Corrupt blob".into());
    }
    let payload = &framed[HEADER_LEN..];
    let raw = if flags & BLOB_FLAG_LZ4 != 0 {
        lz4_flex::block::decompress(payload, raw_len as usize)
            .map_err(|_| "Corrupt blob".to_owned())?
    } else {
        if payload.len() as u64 != raw_len {
            return Err("Corrupt blob".into());
        }
        payload.to_vec()
    };
    if raw.len() as u64 != raw_len || sha256_hex(&raw) != sha256.to_ascii_lowercase() {
        return Err("Corrupt blob".into());
    }
    Ok(raw)
}

fn target_manifest_lock(root: &Path, target_key: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
    use std::sync::{Arc, LazyLock, Mutex};
    static LOCKS: LazyLock<Mutex<std::collections::HashMap<(PathBuf, String), Arc<Mutex<()>>>>> =
        LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));
    let key = (root.to_path_buf(), target_key.to_owned());
    let mut map = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

/// Encodes and atomically writes a target manifest (`KWM1`) with per-target
/// mutual exclusion and optimistic revision verification to prevent lost updates.
pub fn save_manifest(root: &Path, manifest: &mut WebManifest) -> Result<PathBuf, String> {
    ensure_web_root(root)?;
    let lock = target_manifest_lock(root, &manifest.target_key);
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let path = manifest_path(root, &manifest.target_key);
    let disk_rev = if path
        .try_exists()
        .map_err(|e| format!("check web manifest: {e}"))?
    {
        match load_manifest(root, &manifest.target_key) {
            Ok(existing) => Some(existing.revision),
            // If an existing file is corrupt, allow atomic overwrite only after reporting nothing lost.
            Err(_) => None,
        }
    } else {
        None
    };
    if let Some(existing_rev) = disk_rev
        && manifest.revision != existing_rev
    {
        return Err(format!(
            "Web manifest conflict: stale revision {} (disk revision is {})",
            manifest.revision, existing_rev
        ));
    }
    let next_rev = disk_rev.map_or(1, |r| r.saturating_add(1));
    let mut staged = manifest.clone();
    staged.revision = next_rev;
    let json = serde_json::to_vec(&staged).map_err(|e| format!("serialize web manifest: {e}"))?;
    if json.len() > MAX_WEB_MANIFEST_BYTES {
        return Err("Web memory limit reached: manifest_limit".into());
    }
    let compressed = lz4_flex::block::compress(&json);
    let mut framed = Vec::with_capacity(HEADER_LEN + compressed.len());
    framed.extend_from_slice(MANIFEST_MAGIC);
    framed.push(WEB_SCHEMA_VERSION as u8);
    framed.extend_from_slice(&[0u8; 3]);
    framed.extend_from_slice(&(json.len() as u64).to_le_bytes());
    framed.extend_from_slice(&compressed);
    private_files::write_bytes(&path, &framed).map_err(|e| format!("write web manifest: {e}"))?;
    manifest.revision = next_rev;
    // Propagate SQLite index sync errors so silent index drift cannot go unnoticed.
    super::web_index::sync_manifest_to_index(root, manifest, false)
        .map_err(|e| format!("manifest saved, but sqlite index sync failed: {e}"))?;
    Ok(path)
}

/// Loads an existing target manifest; returns `Err("Target not found")` if absent.
pub fn load_manifest(root: &Path, target: &str) -> Result<WebManifest, String> {
    let key = sanitize_target_key(target)?;
    let path = manifest_path(root, &key);
    if !path
        .try_exists()
        .map_err(|e| format!("check web manifest: {e}"))?
    {
        return Err("Target not found".into());
    }
    let framed = fs::read(&path).map_err(|e| format!("read web manifest: {e}"))?;
    if framed.len() < HEADER_LEN || &framed[..4] != MANIFEST_MAGIC {
        return Err("Corrupt web manifest".into());
    }
    let version = framed[4];
    if version != WEB_SCHEMA_VERSION as u8 {
        return Err(format!("Unsupported web manifest version {version}"));
    }
    if framed[5..8] != [0, 0, 0] {
        return Err("Corrupt web manifest".into());
    }
    let raw_len = u64::from_le_bytes(
        framed[8..16]
            .try_into()
            .map_err(|_| "Corrupt web manifest".to_owned())?,
    );
    if raw_len > MAX_WEB_MANIFEST_BYTES as u64 {
        return Err("Web manifest exceeds size limit".into());
    }
    let json = lz4_flex::block::decompress(&framed[HEADER_LEN..], raw_len as usize)
        .map_err(|e| format!("decompress web manifest: {e}"))?;
    serde_json::from_slice(&json).map_err(|e| format!("deserialize web manifest: {e}"))
}

/// Loads an existing manifest or initializes a new empty one (not yet written).
pub fn load_or_create_manifest(root: &Path, target: &str, now_ts: u64) -> Result<WebManifest, String> {
    match load_manifest(root, target) {
        Ok(m) => Ok(m),
        Err(e) if e == "Target not found" => WebManifest::new(target, now_ts),
        Err(e) => Err(e),
    }
}

/// Lists all target manifests in `<root>/targets/` without opening any blob files.
pub fn list_manifests(root: &Path) -> Result<Vec<WebManifest>, String> {
    let dir = targets_dir(root);
    if !dir
        .try_exists()
        .map_err(|e| format!("check web targets dir: {e}"))?
    {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| format!("read web targets dir: {e}"))? {
        let entry = entry.map_err(|e| format!("read web target entry: {e}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = name.strip_suffix(MANIFEST_EXT) else {
            continue;
        };
        if let Ok(m) = load_manifest(root, stem) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(out)
}

/// Stores a raw HTTP exchange (request + optional response) idempotently by `source_key`.
#[allow(clippy::too_many_arguments)]
pub fn record_exchange(
    root: &Path,
    manifest: &mut WebManifest,
    source: &str,
    source_prefix_id: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    request_bytes: &[u8],
    response_bytes: Option<&[u8]>,
    now_ts: u64,
) -> Result<(Option<u64>, bool, Option<&'static str>), String> {
    let req_hash = sha256_hex(request_bytes);
    let resp_hash = response_bytes.map(sha256_hex);
    let source_key = format!(
        "{source_prefix_id}:{req_hash}:{}",
        resp_hash.as_deref().unwrap_or("none")
    );
    if manifest.exchanges.iter().any(|e| e.source_key == source_key) {
        return Ok((None, false, None));
    }
    if manifest.exchanges.len() >= MAX_WEB_EXCHANGES_PER_TARGET {
        return Ok((None, false, Some("manifest_limit")));
    }

    let mut extra_unique: BTreeMap<&str, u64> = BTreeMap::new();
    let req_fits = request_bytes.len() <= MAX_WEB_BLOB_BYTES;
    if req_fits {
        extra_unique.insert(req_hash.as_str(), request_bytes.len() as u64);
    }
    let resp_fits = response_bytes.is_none_or(|b| b.len() <= MAX_WEB_BLOB_BYTES);
    if let (Some(bytes), Some(hash)) = (response_bytes, resp_hash.as_deref())
        && resp_fits
    {
        extra_unique.insert(hash, bytes.len() as u64);
    }
    let quota_ok = manifest.fits_quota_batch(&extra_unique);

    let req_ref = if !req_fits {
        BlobRef {
            sha256: Some(req_hash.clone()),
            len: request_bytes.len() as u64,
            stored: false,
            complete: false,
            reason: Some("blob_too_large".into()),
        }
    } else if !quota_ok {
        BlobRef {
            sha256: Some(req_hash.clone()),
            len: request_bytes.len() as u64,
            stored: false,
            complete: false,
            reason: Some("quota".into()),
        }
    } else {
        store_blob_ref(root, manifest, request_bytes, &req_hash)?
    };
    let resp_ref = match (response_bytes, resp_hash.as_deref()) {
        (Some(bytes), Some(hash)) if !resp_fits => Some(BlobRef {
            sha256: Some(hash.to_owned()),
            len: bytes.len() as u64,
            stored: false,
            complete: false,
            reason: Some("blob_too_large".into()),
        }),
        (Some(bytes), Some(hash)) if !quota_ok => Some(BlobRef {
            sha256: Some(hash.to_owned()),
            len: bytes.len() as u64,
            stored: false,
            complete: false,
            reason: Some("quota".into()),
        }),
        (Some(bytes), Some(hash)) => Some(store_blob_ref(root, manifest, bytes, hash)?),
        _ => None,
    };
    let mut limit_reason: Option<&'static str> = None;
    if !req_fits || !resp_fits {
        limit_reason = Some("blob_too_large");
    } else if !quota_ok {
        limit_reason = Some("quota");
    } else if let Some(ref r) = req_ref.reason {
        limit_reason = Some(if r == "blob_too_large" { "blob_too_large" } else { "quota" });
    } else if let Some(ref rr) = resp_ref
        && let Some(ref r) = rr.reason
    {
        limit_reason = Some(if r == "blob_too_large" { "blob_too_large" } else { "quota" });
    }
    let content_type = response_bytes.and_then(|bytes| {
        let msg = HttpMessage::new(bytes.to_vec());
        let ct = msg.content_type();
        (!ct.is_empty()).then_some(ct)
    });
    let id = manifest.next_exchange_id;
    manifest.next_exchange_id = manifest.next_exchange_id.saturating_add(1);
    manifest.exchanges.push(WebExchange {
        id,
        source: source.to_owned(),
        source_key,
        captured_at: now_ts,
        method: method.trim().to_ascii_uppercase(),
        url: url.to_owned(),
        status,
        content_type,
        request: req_ref,
        response: resp_ref,
    });
    manifest.updated_at = now_ts;
    Ok((Some(id), true, limit_reason))
}

fn store_blob_ref(
    root: &Path,
    manifest: &WebManifest,
    bytes: &[u8],
    sha256: &str,
) -> Result<BlobRef, String> {
    let len = bytes.len() as u64;
    if bytes.len() > MAX_WEB_BLOB_BYTES {
        return Ok(BlobRef {
            sha256: Some(sha256.to_owned()),
            len,
            stored: false,
            complete: false,
            reason: Some("blob_too_large".into()),
        });
    }
    if !manifest.fits_quota(sha256, len) {
        return Ok(BlobRef {
            sha256: Some(sha256.to_owned()),
            len,
            stored: false,
            complete: false,
            reason: Some("quota".into()),
        });
    }
    if !root.join("blobs").join("sha256").is_dir() {
        ensure_web_root(root)?;
    }
    store_blob(root, bytes)?;
    Ok(BlobRef {
        sha256: Some(sha256.to_owned()),
        len,
        stored: true,
        complete: true,
        reason: None,
    })
}

struct PreparedAssetMeta<'a> {
    url: &'a str,
    final_url: &'a str,
    kind: &'a str,
    discovery: &'a str,
    host_scope: &'a str,
    source: &'a str,
    inline: bool,
    page_url: Option<String>,
    parent_exchange_id: Option<u64>,
    parent_asset_id: Option<u64>,
    ref_id: Option<u64>,
    http_status: Option<u16>,
    content_type: Option<String>,
    now_ts: u64,
}

/// Insert, content-deduplicate, or replace-in-place a `WebAsset` in `manifest`.
///
/// Rules (strict dedup + replace):
/// 1. Same URL + same `sha256` -> skip and return existing asset id (`changed = false`).
/// 2. For `kind == "js"`, different URL + same `sha256` -> skip and return existing JS asset id (`changed = false`).
/// 3. Same URL + changed `sha256` -> replace the existing `WebAsset` in place (`changed = true`).
/// 4. New URL + new `sha256` -> append a new `WebAsset` (`changed = true`).
fn commit_prepared_asset(
    manifest: &mut WebManifest,
    meta: PreparedAssetMeta<'_>,
    sha: &str,
    make_blob: impl FnOnce(&WebManifest) -> Result<BlobRef, String>,
) -> Result<(Option<u64>, bool, Option<&'static str>), String> {
    if let Some(existing) = manifest.assets.iter().rev().find(|a| a.url == meta.url)
        && existing.blob.sha256.as_deref() == Some(sha)
    {
        return Ok((Some(existing.id), false, None));
    }
    if meta.kind == "js"
        && let Some(existing) = manifest
            .assets
            .iter()
            .find(|a| a.kind == "js" && a.blob.sha256.as_deref() == Some(sha))
    {
        return Ok((Some(existing.id), false, None));
    }

    if let Some(pos) = manifest.assets.iter().rposition(|a| a.url == meta.url) {
        let blob = make_blob(manifest)?;
        if !blob.stored {
            let reason = match blob.reason.as_deref() {
                Some("blob_too_large") => "blob_too_large",
                _ => "quota",
            };
            return Ok((None, false, Some(reason)));
        }
        let id = manifest.assets[pos].id;
        manifest.assets[pos] = WebAsset {
            id,
            url: meta.url.to_owned(),
            final_url: meta.final_url.to_owned(),
            kind: meta.kind.to_owned(),
            discovery: meta.discovery.to_owned(),
            host_scope: meta.host_scope.to_owned(),
            source: meta.source.to_owned(),
            inline: meta.inline,
            page_url: meta.page_url,
            parent_exchange_id: meta.parent_exchange_id,
            parent_asset_id: meta.parent_asset_id,
            ref_id: meta.ref_id,
            http_status: meta.http_status,
            content_type: meta.content_type,
            fetched_at: meta.now_ts,
            blob,
        };
        manifest.assets.retain(|a| a.url != meta.url || a.id == id);
        manifest.updated_at = meta.now_ts;
        return Ok((Some(id), true, None));
    }

    if manifest.assets.len() >= MAX_WEB_ASSETS_PER_TARGET {
        return Ok((None, false, Some("manifest_limit")));
    }
    let blob = make_blob(manifest)?;
    if !blob.stored {
        let reason = match blob.reason.as_deref() {
            Some("blob_too_large") => "blob_too_large",
            _ => "quota",
        };
        return Ok((None, false, Some(reason)));
    }
    let id = manifest.next_asset_id;
    manifest.next_asset_id = manifest.next_asset_id.saturating_add(1);
    manifest.assets.push(WebAsset {
        id,
        url: meta.url.to_owned(),
        final_url: meta.final_url.to_owned(),
        kind: meta.kind.to_owned(),
        discovery: meta.discovery.to_owned(),
        host_scope: meta.host_scope.to_owned(),
        source: meta.source.to_owned(),
        inline: meta.inline,
        page_url: meta.page_url,
        parent_exchange_id: meta.parent_exchange_id,
        parent_asset_id: meta.parent_asset_id,
        ref_id: meta.ref_id,
        http_status: meta.http_status,
        content_type: meta.content_type,
        fetched_at: meta.now_ts,
        blob,
    });
    manifest.updated_at = meta.now_ts;
    Ok((Some(id), true, None))
}

fn prestored_blob_ref(manifest: &WebManifest, sha256: &str, len: u64) -> Result<BlobRef, String> {
    if !manifest.fits_quota(sha256, len) {
        return Ok(BlobRef {
            sha256: Some(sha256.to_owned()),
            len,
            stored: false,
            complete: false,
            reason: Some("quota".into()),
        });
    }
    Ok(BlobRef {
        sha256: Some(sha256.to_owned()),
        len,
        stored: true,
        complete: true,
        reason: None,
    })
}

pub(super) fn record_asset(
    root: &Path,
    manifest: &mut WebManifest,
    url: &str,
    final_url: &str,
    kind: &str,
    discovery: &str,
    host_scope: &str,
    source: &str,
    inline: bool,
    page_url: Option<String>,
    parent_exchange_id: Option<u64>,
    parent_asset_id: Option<u64>,
    ref_id: Option<u64>,
    http_status: Option<u16>,
    content_type: Option<String>,
    body: &[u8],
    now_ts: u64,
) -> Result<(Option<u64>, bool, Option<&'static str>), String> {
    let sha = sha256_hex(body);
    commit_prepared_asset(
        manifest,
        PreparedAssetMeta {
            url,
            final_url,
            kind,
            discovery,
            host_scope,
            source,
            inline,
            page_url,
            parent_exchange_id,
            parent_asset_id,
            ref_id,
            http_status,
            content_type,
            now_ts,
        },
        &sha,
        |m| store_blob_ref(root, m, body, &sha),
    )
}

fn upsert_ref(
    manifest: &mut WebManifest,
    url: &str,
    host_scope: &str,
    discovery: &str,
    page_url: Option<String>,
    parent_exchange_id: Option<u64>,
    parent_asset_id: Option<u64>,
    now_ts: u64,
) -> (Option<u64>, bool, Option<&'static str>) {
    if let Some(existing) = manifest.refs.iter().find(|r| {
        r.url == url && r.page_url == page_url && r.discovery == discovery
    }) {
        return (Some(existing.id), false, None);
    }
    if manifest.refs.len() >= MAX_WEB_REFS_PER_TARGET {
        return (None, false, Some("manifest_limit"));
    }
    let existing_asset_id = manifest
        .assets
        .iter()
        .rev()
        .find(|a| a.url == url)
        .map(|a| a.id);
    let id = manifest.next_ref_id;
    manifest.next_ref_id = manifest.next_ref_id.saturating_add(1);
    manifest.refs.push(WebRef {
        id,
        url: url.to_owned(),
        host_scope: host_scope.to_owned(),
        discovery: discovery.to_owned(),
        page_url,
        parent_exchange_id,
        parent_asset_id,
        status: if existing_asset_id.is_some() {
            "captured".into()
        } else {
            "pending".into()
        },
        asset_id: existing_asset_id,
        error: None,
        first_seen_at: now_ts,
        last_attempt_at: None,
    });
    manifest.updated_at = now_ts;
    (Some(id), true, None)
}

fn mark_refs_captured(manifest: &mut WebManifest, url: &str, asset_id: u64, now_ts: u64) {
    for r in &mut manifest.refs {
        if r.url == url && matches!(r.status.as_str(), "pending" | "failed" | "skipped_policy") {
            r.status = "captured".into();
            r.asset_id = Some(asset_id);
            r.error = None;
            r.last_attempt_at = Some(now_ts);
        }
    }
}

/// Strictly dechunks Transfer-Encoding and decodes Content-Encoding without ever
/// falling back to raw compressed bytes on failure or unsupported encoding.
fn decoded_http_body_strict(
    raw_response: &[u8],
) -> Result<(Option<String>, Vec<u8>), (&'static str, String)> {
    let opts = ReadOptions {
        limits: Limits {
            body: MAX_WEB_BLOB_BYTES,
            unpack: MAX_WEB_BLOB_BYTES,
        },
        stream_url: false,
        stream_events: false,
        strip_chunked: true,
        store_streams: true,
        understand_continue: true,
        remove_continue: true,
        unpack: false,
    };
    let msg = match read_response(raw_response, "GET", opts) {
        Ok(r) => {
            if r.state == BodyState::LimitReached {
                return Err(("oversize", "Response body exceeds MAX_WEB_BLOB_BYTES".into()));
            }
            if r.state == BodyState::Incomplete {
                return Err(("failed", "Incomplete HTTP response body".into()));
            }
            r.message
        }
        Err(_) => HttpMessage::new(raw_response.to_vec()),
    };
    let ct_raw = msg.content_type();
    let ct = (!ct_raw.is_empty()).then_some(ct_raw);
    let enc = msg.headers("Content-Encoding").join(",");
    let enc_trimmed = enc.trim();
    let raw_body = msg.body();
    if enc_trimmed.is_empty() || enc_trimmed.eq_ignore_ascii_case("identity") {
        if raw_body.len() > MAX_WEB_BLOB_BYTES {
            return Err(("oversize", "Response body exceeds MAX_WEB_BLOB_BYTES".into()));
        }
        return Ok((ct, raw_body.to_vec()));
    }
    match decode_body(enc_trimmed, raw_body, MAX_WEB_BLOB_BYTES) {
        Ok(Some(decoded)) => Ok((ct, decoded)),
        Ok(None) => Err(("failed", format!("Unsupported Content-Encoding '{enc_trimmed}'"))),
        Err(DecodeError::TooLarge) => {
            Err(("oversize", "Decoded body exceeds MAX_WEB_BLOB_BYTES".into()))
        }
        Err(DecodeError::Invalid(e)) => Err(("failed", format!("Content-Encoding decode error: {e}"))),
    }
}

/// Extracts inline JS assets and external script/modulepreload refs from one stored exchange.
/// Also saves direct JS responses (`discovery = "history_js"`).
pub fn extract_js_from_exchange(
    root: &Path,
    manifest: &mut WebManifest,
    exchange_id: u64,
    force: bool,
    now_ts: u64,
) -> Result<(usize, usize, Option<&'static str>), String> {
    if !force && manifest.extracted_exchange_ids.contains(&exchange_id) {
        return Ok((0, 0, None));
    }
    let Some(ex) = manifest.exchanges.iter().find(|e| e.id == exchange_id).cloned() else {
        return Ok((0, 0, None));
    };
    let Some(resp_ref) = ex.response.as_ref() else {
        manifest.extracted_exchange_ids.insert(exchange_id);
        return Ok((0, 0, None));
    };
    if !resp_ref.stored {
        return Ok((0, 0, None));
    }
    let Some(ref sha) = resp_ref.sha256 else {
        return Ok((0, 0, None));
    };
    let raw_response = read_blob(root, sha)?;
    let (ct, body) = match decoded_http_body_strict(&raw_response) {
        Ok(v) => v,
        Err(("oversize", _)) => return Ok((0, 0, Some("blob_too_large"))),
        Err((_, _)) => {
            manifest.extracted_exchange_ids.insert(exchange_id);
            return Ok((0, 0, None));
        }
    };
    let mut assets_created = 0usize;
    let mut refs_added = 0usize;

    if is_js_response(ct.as_deref(), &ex.url) {
        let host_scope = match classify_fetch_url(&manifest.target_key, &ex.url, true) {
            FetchUrlClass::SameHost => "same_host",
            _ => "cdn",
        };
        let (aid, created, limit_reason) = record_asset(
            root,
            manifest,
            &ex.url,
            &ex.url,
            "js",
            "history_js",
            host_scope,
            &ex.source,
            false,
            None,
            Some(ex.id),
            None,
            None,
            ex.status,
            ct,
            &body,
            now_ts,
        )?;
        if created {
            assets_created += 1;
        }
        if let Some(id) = aid {
            mark_refs_captured(manifest, &ex.url, id, now_ts);
        }
        manifest.extracted_exchange_ids.insert(exchange_id);
        return Ok((assets_created, refs_added, limit_reason));
    }

    if is_html_response(ct.as_deref(), &body) {
        let html = String::from_utf8_lossy(&body);
        let extracted = extract_html_scripts(&html, &ex.url, &manifest.target_key);
        for (idx, script) in extracted.inline_scripts.into_iter().enumerate() {
            let inline_url = format!("{}#kibo-inline-script-{}", ex.url, idx + 1);
            let (_, created, limit_reason) = record_asset(
                root,
                manifest,
                &inline_url,
                &inline_url,
                "js",
                "inline_script",
                "inline",
                "inline_script",
                true,
                Some(ex.url.clone()),
                Some(ex.id),
                None,
                None,
                ex.status,
                Some("application/javascript".into()),
                script.as_bytes(),
                now_ts,
            )?;
            if created {
                assets_created += 1;
            }
            if limit_reason.is_some() {
                return Ok((assets_created, refs_added, limit_reason));
            }
        }
        for r in extracted.external_refs {
            let (_, created, ref_limit) = upsert_ref(
                manifest,
                &r.url,
                r.host_scope,
                r.discovery,
                Some(ex.url.clone()),
                Some(ex.id),
                None,
                now_ts,
            );
            if created {
                refs_added += 1;
            }
            if ref_limit.is_some() {
                return Ok((assets_created, refs_added, ref_limit));
            }
        }
    }

    manifest.extracted_exchange_ids.insert(exchange_id);
    Ok((assets_created, refs_added, None))
}

/// One proxy history entry snapshot ready for off-thread parallel capture & JS extraction.
#[derive(Clone, Debug)]
pub struct HistoryBatchEntry {
    pub hist_id: usize,
    pub method: String,
    pub url: String,
    pub req_bytes: Vec<u8>,
    pub resp_bytes: Option<Vec<u8>>,
}

struct PreparedInlineScript {
    inline_url: String,
    bytes_len: usize,
    sha256: String,
    framed: Vec<u8>,
}

enum PreparedJsExtraction {
    None,
    Oversize,
    DecodeFailed,
    DirectJs {
        ct: Option<String>,
        sha256: String,
        body_len: usize,
        framed: Vec<u8>,
    },
    Html {
        inline_scripts: Vec<PreparedInlineScript>,
        external_refs: Vec<super::web_assets::DiscoveredRef>,
    },
}

struct PreparedHistoryItem {
    method: String,
    url: String,
    status_code: Option<u16>,
    content_type: Option<String>,
    req_hash: String,
    req_len: usize,
    req_framed: Option<Vec<u8>>,
    resp_hash: Option<String>,
    resp_len: Option<usize>,
    resp_framed: Option<Vec<u8>>,
    source_key: String,
    extraction: PreparedJsExtraction,
}

fn prepare_js_extraction_from_raw(
    raw_response: &[u8],
    url: &str,
    target_key: &str,
) -> PreparedJsExtraction {
    let (ct, body) = match decoded_http_body_strict(raw_response) {
        Ok(v) => v,
        Err(("oversize", _)) => return PreparedJsExtraction::Oversize,
        Err((_, _)) => return PreparedJsExtraction::DecodeFailed,
    };
    if is_js_response(ct.as_deref(), url) {
        let sha256 = sha256_hex(&body);
        let framed = encode_blob_framed(&body);
        return PreparedJsExtraction::DirectJs {
            ct,
            sha256,
            body_len: body.len(),
            framed,
        };
    }
    if is_html_response(ct.as_deref(), &body) {
        let html = String::from_utf8_lossy(&body);
        let extracted = extract_html_scripts(&html, url, target_key);
        let inline_scripts = extracted
            .inline_scripts
            .into_iter()
            .enumerate()
            .filter_map(|(idx, script)| {
                let bytes = script.as_bytes();
                if bytes.len() > MAX_WEB_BLOB_BYTES {
                    return None;
                }
                let inline_url = format!("{url}#kibo-inline-script-{}", idx + 1);
                let sha256 = sha256_hex(bytes);
                let framed = encode_blob_framed(bytes);
                Some(PreparedInlineScript {
                    inline_url,
                    bytes_len: bytes.len(),
                    sha256,
                    framed,
                })
            })
            .collect();
        return PreparedJsExtraction::Html {
            inline_scripts,
            external_refs: extracted.external_refs,
        };
    }
    PreparedJsExtraction::None
}

fn prepare_history_item(
    entry: HistoryBatchEntry,
    target_key: &str,
    extract_js: bool,
) -> PreparedHistoryItem {
    let req_hash = sha256_hex(&entry.req_bytes);
    let resp_hash = entry.resp_bytes.as_deref().map(sha256_hex);
    let source_key = format!(
        "history:{}:{req_hash}:{}",
        entry.hist_id,
        resp_hash.as_deref().unwrap_or("none")
    );
    let req_len = entry.req_bytes.len();
    let req_framed = (req_len <= MAX_WEB_BLOB_BYTES).then(|| encode_blob_framed(&entry.req_bytes));

    let (status_code, content_type, resp_len, resp_framed, extraction) =
        if let Some(ref resp) = entry.resp_bytes {
            let msg = HttpMessage::new(resp.clone());
            let sc = msg.status_code();
            let status_code = (sc > 0).then_some(sc);
            let ct = msg.content_type();
            let content_type = (!ct.is_empty()).then_some(ct);
            let rlen = resp.len();
            let framed = (rlen <= MAX_WEB_BLOB_BYTES).then(|| encode_blob_framed(resp));
            let ext = if extract_js && rlen <= MAX_WEB_BLOB_BYTES {
                prepare_js_extraction_from_raw(resp, &entry.url, target_key)
            } else {
                PreparedJsExtraction::None
            };
            (status_code, content_type, Some(rlen), framed, ext)
        } else {
            (None, None, None, None, PreparedJsExtraction::None)
        };

    PreparedHistoryItem {
        method: entry.method,
        url: entry.url,
        status_code,
        content_type,
        req_hash,
        req_len,
        req_framed,
        resp_hash,
        resp_len,
        resp_framed,
        source_key,
        extraction,
    }
}

/// Captures a batch of proxy history entries into project web memory using a
/// multi-worker CPU/disk pipeline for hashing, LZ4 compression, blob writes, and
/// in-RAM HTML/JS extraction (eliminating redundant disk re-reads).
pub fn sync_history_batch(
    root: &Path,
    target: &str,
    entries: Vec<HistoryBatchEntry>,
    extract_js: bool,
    explicit_ids: bool,
    now_ts: u64,
) -> Result<Value, String> {
    let mut manifest = load_or_create_manifest(root, target, now_ts)?;
    ensure_web_root(root)?;
    let target_key = manifest.target_key.clone();

    let mut existing_keys: HashSet<String> = manifest
        .exchanges
        .iter()
        .map(|e| e.source_key.clone())
        .collect();

    let mut scanned = 0usize;
    let mut skipped_other_host = 0usize;
    let mut in_host_entries: Vec<(usize, Option<HistoryBatchEntry>)> =
        Vec::with_capacity(entries.len());

    for entry in entries {
        scanned += 1;
        let host = Url::parse(&entry.url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase()))
            .unwrap_or_default();
        if host != target_key {
            skipped_other_host += 1;
            in_host_entries.push((entry.hist_id, None));
        } else {
            in_host_entries.push((entry.hist_id, Some(entry)));
        }
    }

    let to_prepare: Vec<HistoryBatchEntry> = in_host_entries
        .iter()
        .filter_map(|(_, opt)| opt.clone())
        .collect();

    let prepared_vec: Vec<PreparedHistoryItem> = if to_prepare.len() < 4 {
        to_prepare
            .into_iter()
            .map(|e| prepare_history_item(e, &target_key, extract_js))
            .collect()
    } else {
        let workers = resource_pool::clamp_worker_threads(to_prepare.len()).min(8);
        let total = to_prepare.len();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<PreparedHistoryItem>>> =
            (0..total).map(|_| Mutex::new(None)).collect();
        let items_ref = &to_prepare;
        let run_worker = || loop {
            let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= total {
                break;
            }
            let prepared = prepare_history_item(items_ref[i].clone(), &target_key, extract_js);
            *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(prepared);
        };
        std::thread::scope(|s| {
            for wid in 0..workers.saturating_sub(1) {
                let _ = resource_pool::spawn_managed_scoped(
                    s,
                    resource_pool::ThreadClass::Cpu,
                    format!("kibo-web-capture-{wid}"),
                    run_worker,
                );
            }
            run_worker();
        });
        slots
            .into_iter()
            .filter_map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
            .collect()
    };

    // Write all unique new blobs in parallel before merging into the manifest.
    let mut blobs_to_write: Vec<(String, Vec<u8>)> = Vec::new();
    for item in &prepared_vec {
        if existing_keys.contains(&item.source_key) {
            continue;
        }
        if let Some(ref framed) = item.req_framed {
            blobs_to_write.push((item.req_hash.clone(), framed.clone()));
        }
        if let (Some(rhash), Some(framed)) = (&item.resp_hash, &item.resp_framed) {
            blobs_to_write.push((rhash.clone(), framed.clone()));
        }
        match &item.extraction {
            PreparedJsExtraction::DirectJs { sha256, framed, .. } => {
                blobs_to_write.push((sha256.clone(), framed.clone()));
            }
            PreparedJsExtraction::Html { inline_scripts, .. } => {
                for s in inline_scripts {
                    blobs_to_write.push((s.sha256.clone(), s.framed.clone()));
                }
            }
            _ => {}
        }
    }
    write_unique_blobs_parallel(root, blobs_to_write)?;

    // Deterministic sequential merge into manifest.
    let mut latest_asset_sha: HashMap<String, (u64, Option<String>)> = HashMap::new();
    for a in &manifest.assets {
        latest_asset_sha.insert(a.url.clone(), (a.id, a.blob.sha256.clone()));
    }

    let mut captured_exchanges = 0usize;
    let mut skipped_existing = 0usize;
    let mut skipped_oversize = 0usize;
    let mut assets_created = 0usize;
    let mut refs_added = 0usize;
    let mut exchange_ids = Vec::new();
    let mut limit_reached = false;
    let mut limit_reason: Option<&'static str> = None;
    let mut last_scanned = manifest.history_watermark;

    let mut prepared_iter = prepared_vec.into_iter();
    for (hist_id, opt) in in_host_entries {
        if opt.is_none() {
            if !explicit_ids {
                last_scanned = hist_id as u64;
            }
            continue;
        }
        let Some(item) = prepared_iter.next() else {
            continue;
        };
        if !existing_keys.insert(item.source_key.clone()) {
            skipped_existing += 1;
            if !explicit_ids {
                last_scanned = hist_id as u64;
            }
            continue;
        }
        if manifest.exchanges.len() >= MAX_WEB_EXCHANGES_PER_TARGET {
            limit_reached = true;
            limit_reason = Some("manifest_limit");
            break;
        }

        let mut extra_unique: BTreeMap<&str, u64> = BTreeMap::new();
        let req_fits = item.req_framed.is_some();
        if req_fits {
            extra_unique.insert(item.req_hash.as_str(), item.req_len as u64);
        }
        let resp_fits = item.resp_len.is_none() || item.resp_framed.is_some();
        if let (Some(rlen), Some(rhash)) = (item.resp_len, item.resp_hash.as_deref())
            && resp_fits
        {
            extra_unique.insert(rhash, rlen as u64);
        }
        let quota_ok = manifest.fits_quota_batch(&extra_unique);

        let req_ref = if !req_fits {
            BlobRef {
                sha256: Some(item.req_hash.clone()),
                len: item.req_len as u64,
                stored: false,
                complete: false,
                reason: Some("blob_too_large".into()),
            }
        } else if !quota_ok {
            BlobRef {
                sha256: Some(item.req_hash.clone()),
                len: item.req_len as u64,
                stored: false,
                complete: false,
                reason: Some("quota".into()),
            }
        } else {
            BlobRef {
                sha256: Some(item.req_hash.clone()),
                len: item.req_len as u64,
                stored: true,
                complete: true,
                reason: None,
            }
        };
        let resp_ref = match (item.resp_len, item.resp_hash.as_deref()) {
            (Some(rlen), Some(rhash)) if !resp_fits => Some(BlobRef {
                sha256: Some(rhash.to_owned()),
                len: rlen as u64,
                stored: false,
                complete: false,
                reason: Some("blob_too_large".into()),
            }),
            (Some(rlen), Some(rhash)) if !quota_ok => Some(BlobRef {
                sha256: Some(rhash.to_owned()),
                len: rlen as u64,
                stored: false,
                complete: false,
                reason: Some("quota".into()),
            }),
            (Some(rlen), Some(rhash)) => Some(BlobRef {
                sha256: Some(rhash.to_owned()),
                len: rlen as u64,
                stored: true,
                complete: true,
                reason: None,
            }),
            _ => None,
        };

        let ex_limit_reason = if !req_fits || !resp_fits {
            Some("blob_too_large")
        } else if !quota_ok {
            Some("quota")
        } else {
            None
        };

        let eid = manifest.next_exchange_id;
        manifest.next_exchange_id = manifest.next_exchange_id.saturating_add(1);
        manifest.exchanges.push(WebExchange {
            id: eid,
            source: "proxy_history".to_owned(),
            source_key: item.source_key,
            captured_at: now_ts,
            method: item.method.trim().to_ascii_uppercase(),
            url: item.url.clone(),
            status: item.status_code,
            content_type: item.content_type,
            request: req_ref,
            response: resp_ref,
        });
        manifest.updated_at = now_ts;

        if let Some(r) = ex_limit_reason {
            limit_reached = true;
            limit_reason = Some(r);
            if r == "blob_too_large" {
                skipped_oversize += 1;
                captured_exchanges += 1;
                exchange_ids.push(eid);
                if !explicit_ids {
                    last_scanned = hist_id as u64;
                }
                continue;
            }
            break;
        }
        if !explicit_ids {
            last_scanned = hist_id as u64;
        }
        captured_exchanges += 1;
        exchange_ids.push(eid);

        if extract_js {
            match item.extraction {
                PreparedJsExtraction::Oversize => {
                    limit_reached = true;
                    limit_reason = Some("blob_too_large");
                }
                PreparedJsExtraction::DecodeFailed | PreparedJsExtraction::None => {
                    manifest.extracted_exchange_ids.insert(eid);
                }
                PreparedJsExtraction::DirectJs {
                    ct,
                    sha256,
                    body_len,
                    ..
                } => {
                    let host_scope = match classify_fetch_url(&target_key, &item.url, true) {
                        FetchUrlClass::SameHost => "same_host",
                        _ => "cdn",
                    };
                    match commit_prepared_asset(
                        &mut manifest,
                        PreparedAssetMeta {
                            url: &item.url,
                            final_url: &item.url,
                            kind: "js",
                            discovery: "history_js",
                            host_scope,
                            source: "proxy_history",
                            inline: false,
                            page_url: None,
                            parent_exchange_id: Some(eid),
                            parent_asset_id: None,
                            ref_id: None,
                            http_status: item.status_code,
                            content_type: ct,
                            now_ts,
                        },
                        &sha256,
                        |m| prestored_blob_ref(m, &sha256, body_len as u64),
                    )? {
                        (None, _, reason) => {
                            limit_reached = true;
                            limit_reason = reason;
                            break;
                        }
                        (Some(aid), changed, _) => {
                            if changed {
                                assets_created += 1;
                            }
                            mark_refs_captured(&mut manifest, &item.url, aid, now_ts);
                            manifest.extracted_exchange_ids.insert(eid);
                        }
                    }
                }
                PreparedJsExtraction::Html {
                    inline_scripts,
                    external_refs,
                } => {
                    let mut aborted = false;
                    for s in inline_scripts {
                        match commit_prepared_asset(
                            &mut manifest,
                            PreparedAssetMeta {
                                url: &s.inline_url,
                                final_url: &s.inline_url,
                                kind: "js",
                                discovery: "inline_script",
                                host_scope: "inline",
                                source: "inline_script",
                                inline: true,
                                page_url: Some(item.url.clone()),
                                parent_exchange_id: Some(eid),
                                parent_asset_id: None,
                                ref_id: None,
                                http_status: item.status_code,
                                content_type: Some("application/javascript".into()),
                                now_ts,
                            },
                            &s.sha256,
                            |m| prestored_blob_ref(m, &s.sha256, s.bytes_len as u64),
                        )? {
                            (None, _, reason) => {
                                limit_reached = true;
                                limit_reason = reason;
                                aborted = true;
                                break;
                            }
                            (Some(_), changed, _) => {
                                if changed {
                                    assets_created += 1;
                                }
                            }
                        }
                    }
                    if aborted {
                        break;
                    }
                    for r in external_refs {
                        let (_, created, ref_limit) = upsert_ref(
                            &mut manifest,
                            &r.url,
                            r.host_scope,
                            r.discovery,
                            Some(item.url.clone()),
                            Some(eid),
                            None,
                            now_ts,
                        );
                        if created {
                            refs_added += 1;
                        }
                        if let Some(lim) = ref_limit {
                            limit_reached = true;
                            limit_reason = Some(lim);
                            aborted = true;
                            break;
                        }
                    }
                    if aborted {
                        break;
                    }
                    manifest.extracted_exchange_ids.insert(eid);
                }
            }
        }
    }

    if !explicit_ids {
        manifest.history_watermark = last_scanned;
    }
    save_manifest(root, &mut manifest)?;
    let refs_pending = manifest.refs.iter().filter(|r| r.status == "pending").count();
    Ok(json!({
        "action": "sync_history",
        "target": target_key,
        "storage": "project_web_memory",
        "scanned": scanned,
        "captured_exchanges": captured_exchanges,
        "skipped_existing": skipped_existing,
        "skipped_other_host": skipped_other_host,
        "skipped_oversize": skipped_oversize,
        "history_watermark": manifest.history_watermark,
        "assets_created": assets_created,
        "refs_added": refs_added,
        "refs_pending": refs_pending,
        "exchange_ids": exchange_ids,
        "limit_reached": limit_reached,
        "reason": limit_reason,
    }))
}

/// Extracts JS assets and external script refs across all stored exchanges in a target
/// manifest using parallel workers for blob reads, HTTP decoding, and HTML parsing.
pub fn extract_js_batch(
    root: &Path,
    target: &str,
    force: bool,
    now_ts: u64,
) -> Result<Value, String> {
    let mut manifest = load_or_create_manifest(root, target, now_ts)?;
    ensure_web_root(root)?;
    let target_key = manifest.target_key.clone();

    let candidates: Vec<(u64, String, Option<u16>, Option<String>)> = manifest
        .exchanges
        .iter()
        .filter(|e| force || !manifest.extracted_exchange_ids.contains(&e.id))
        .filter_map(|e| {
            let r = e.response.as_ref()?;
            if !r.stored {
                return None;
            }
            Some((e.id, e.url.clone(), e.status, r.sha256.clone()))
        })
        .collect();

    // Mark exchanges without response as extracted immediately (matching extract_js_from_exchange).
    let no_resp_ids: Vec<u64> = manifest
        .exchanges
        .iter()
        .filter(|e| (force || !manifest.extracted_exchange_ids.contains(&e.id)) && e.response.is_none())
        .map(|e| e.id)
        .collect();
    for id in no_resp_ids {
        manifest.extracted_exchange_ids.insert(id);
    }

    let prepared: Vec<(u64, String, Option<u16>, PreparedJsExtraction)> = if candidates.len() < 4 {
        candidates
            .into_iter()
            .filter_map(|(eid, url, status, sha)| {
                let sha = sha?;
                let raw = read_blob(root, &sha).ok()?;
                let ext = prepare_js_extraction_from_raw(&raw, &url, &target_key);
                Some((eid, url, status, ext))
            })
            .collect()
    } else {
        let workers = resource_pool::clamp_worker_threads(candidates.len()).min(8);
        let total = candidates.len();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<(u64, String, Option<u16>, PreparedJsExtraction)>>> =
            (0..total).map(|_| Mutex::new(None)).collect();
        let cand_ref = &candidates;
        let run_worker = || loop {
            let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= total {
                break;
            }
            let (eid, ref url, status, ref sha) = cand_ref[i];
            let Some(sha) = sha.as_deref() else {
                continue;
            };
            let Ok(raw) = read_blob(root, sha) else {
                continue;
            };
            let ext = prepare_js_extraction_from_raw(&raw, url, &target_key);
            *slots[i].lock().unwrap_or_else(|e| e.into_inner()) =
                Some((eid, url.clone(), status, ext));
        };
        std::thread::scope(|s| {
            for wid in 0..workers.saturating_sub(1) {
                let _ = resource_pool::spawn_managed_scoped(
                    s,
                    resource_pool::ThreadClass::Cpu,
                    format!("kibo-web-extract-{wid}"),
                    run_worker,
                );
            }
            run_worker();
        });
        slots
            .into_iter()
            .filter_map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
            .collect()
    };

    let mut blobs_to_write: Vec<(String, Vec<u8>)> = Vec::new();
    for (_, _, _, ext) in &prepared {
        match ext {
            PreparedJsExtraction::DirectJs { sha256, framed, .. } => {
                blobs_to_write.push((sha256.clone(), framed.clone()));
            }
            PreparedJsExtraction::Html { inline_scripts, .. } => {
                for s in inline_scripts {
                    blobs_to_write.push((s.sha256.clone(), s.framed.clone()));
                }
            }
            _ => {}
        }
    }
    write_unique_blobs_parallel(root, blobs_to_write)?;

    let mut latest_asset_sha: HashMap<String, (u64, Option<String>)> = HashMap::new();
    for a in &manifest.assets {
        latest_asset_sha.insert(a.url.clone(), (a.id, a.blob.sha256.clone()));
    }
    let mut assets_created = 0usize;
    let mut refs_added = 0usize;
    let mut limit_reached = false;

    for (eid, url, status, ext) in prepared {
        match ext {
            PreparedJsExtraction::Oversize => {
                limit_reached = true;
                break;
            }
            PreparedJsExtraction::DecodeFailed | PreparedJsExtraction::None => {
                manifest.extracted_exchange_ids.insert(eid);
            }
            PreparedJsExtraction::DirectJs { ct, sha256, body_len, .. } => {
                let host_scope = match classify_fetch_url(&target_key, &url, true) {
                    FetchUrlClass::SameHost => "same_host",
                    _ => "cdn",
                };
                match commit_prepared_asset(
                    &mut manifest,
                    PreparedAssetMeta {
                        url: &url,
                        final_url: &url,
                        kind: "js",
                        discovery: "history_js",
                        host_scope,
                        source: "proxy_history",
                        inline: false,
                        page_url: None,
                        parent_exchange_id: Some(eid),
                        parent_asset_id: None,
                        ref_id: None,
                        http_status: status,
                        content_type: ct,
                        now_ts,
                    },
                    &sha256,
                    |m| prestored_blob_ref(m, &sha256, body_len as u64),
                )? {
                    (None, _, _) => {
                        limit_reached = true;
                        break;
                    }
                    (Some(aid), changed, _) => {
                        if changed {
                            assets_created += 1;
                        }
                        mark_refs_captured(&mut manifest, &url, aid, now_ts);
                        manifest.extracted_exchange_ids.insert(eid);
                    }
                }
            }
            PreparedJsExtraction::Html { inline_scripts, external_refs } => {
                let mut aborted = false;
                for s in inline_scripts {
                    match commit_prepared_asset(
                        &mut manifest,
                        PreparedAssetMeta {
                            url: &s.inline_url,
                            final_url: &s.inline_url,
                            kind: "js",
                            discovery: "inline_script",
                            host_scope: "inline",
                            source: "inline_script",
                            inline: true,
                            page_url: Some(url.clone()),
                            parent_exchange_id: Some(eid),
                            parent_asset_id: None,
                            ref_id: None,
                            http_status: status,
                            content_type: Some("application/javascript".into()),
                            now_ts,
                        },
                        &s.sha256,
                        |m| prestored_blob_ref(m, &s.sha256, s.bytes_len as u64),
                    )? {
                        (None, _, _) => {
                            limit_reached = true;
                            aborted = true;
                            break;
                        }
                        (Some(_), changed, _) => {
                            if changed {
                                assets_created += 1;
                            }
                        }
                    }
                }
                if aborted {
                    break;
                }
                for r in external_refs {
                    let (_, created, ref_limit) = upsert_ref(
                        &mut manifest,
                        &r.url,
                        r.host_scope,
                        r.discovery,
                        Some(url.clone()),
                        Some(eid),
                        None,
                        now_ts,
                    );
                    if created {
                        refs_added += 1;
                    }
                    if ref_limit.is_some() {
                        limit_reached = true;
                        aborted = true;
                        break;
                    }
                }
                if aborted {
                    break;
                }
                manifest.extracted_exchange_ids.insert(eid);
            }
        }
    }

    save_manifest(root, &mut manifest)?;
    let refs_pending = manifest.refs.iter().filter(|r| r.status == "pending").count();
    Ok(json!({
        "action": "extract_js",
        "target": target_key,
        "storage": "project_web_memory",
        "assets_created": assets_created,
        "refs_added": refs_added,
        "refs_pending": refs_pending,
        "limit_reached": limit_reached,
    }))
}

fn split_http_head_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

fn format_headers(head: &[u8], redact_secrets: bool) -> String {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(text.len());
    for (idx, line) in text.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if idx > 0
            && redact_secrets
            && let Some((k, _)) = line.split_once(':')
            && matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "set-cookie"
                    | "x-api-key"
            )
        {
            out.push_str(k.trim());
            out.push_str(": [REDACTED]");
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Reads a bounded slice of one exchange part (`request` or `response`).
pub fn read_exchange_part(
    root: &Path,
    manifest: &WebManifest,
    exchange_id: u64,
    part: &str,
    offset: usize,
    limit: usize,
    redact_secrets: bool,
) -> Result<Value, String> {
    let ex = manifest
        .exchanges
        .iter()
        .find(|e| e.id == exchange_id)
        .ok_or("Exchange not found")?;
    let blob_ref = match part {
        "request" => Some(&ex.request),
        "response" => ex.response.as_ref(),
        _ => return Err(format!("Unknown exchange part '{part}'")),
    };
    let Some(bref) = blob_ref else {
        return Ok(Value::Null);
    };
    let ref_str = manifest.exchange_ref(ex.id);
    if !bref.stored {
        return Ok(json!({
            "ref": ref_str,
            "part": part,
            "sha256": bref.sha256,
            "total_bytes": bref.len,
            "stored": false,
            "complete": bref.complete,
            "reason": bref.reason,
        }));
    }
    let sha = bref.sha256.as_deref().ok_or("Blob not found")?;
    let raw = read_blob(root, sha)?;
    let (head, body) = split_http_head_body(&raw);
    let cap = limit.clamp(1, 16 * 1024);
    let start = offset.min(body.len());
    let end = start.saturating_add(cap).min(body.len());
    let slice = &body[start..end];
    let (body_str, encoding) = match std::str::from_utf8(slice) {
        Ok(s) => (s.to_owned(), "utf8"),
        Err(_) => (BASE64.encode(slice), "base64"),
    };
    Ok(json!({
        "ref": ref_str,
        "part": part,
        "sha256": sha,
        "total_bytes": raw.len(),
        "stored": true,
        "complete": bref.complete,
        "headers": format_headers(head, redact_secrets),
        "body": body_str,
        "body_offset": start,
        "body_total_bytes": body.len(),
        "returned_bytes": slice.len(),
        "next_offset": end,
        "eof": end >= body.len(),
        "encoding": encoding,
        "secrets_redacted": redact_secrets,
    }))
}

/// Reads a bounded byte-range or line-range slice of a stored JS/map asset.
pub fn read_asset_slice(
    root: &Path,
    manifest: &WebManifest,
    asset_id: Option<u64>,
    url: Option<&str>,
    offset: usize,
    limit: usize,
    line_start: Option<usize>,
    line_end: Option<usize>,
) -> Result<Value, String> {
    let asset = if let Some(id) = asset_id {
        manifest.assets.iter().find(|a| a.id == id)
    } else if let Some(u) = url {
        manifest.assets.iter().rev().find(|a| a.url == u)
    } else {
        return Err("Missing asset id or url".into());
    }
    .ok_or("Asset not found")?;

    let sha = asset.blob.sha256.as_deref().ok_or("Blob not found")?;
    let raw = read_blob(root, sha)?;
    let full_text = String::from_utf8_lossy(&raw);
    let total_lines = full_text.lines().count().max(1);
    let byte_cap = limit.clamp(1, 16 * 1024);

    if let Some(ls) = line_start {
        let start_l = ls.max(1);
        let end_l = line_end
            .unwrap_or_else(|| start_l.saturating_add(49))
            .max(start_l)
            .min(start_l.saturating_add(199));
        let mut out = String::new();
        let mut actual_end = start_l;
        let mut eof = true;
        let mut truncated = false;
        for (idx, line) in full_text.lines().enumerate() {
            let line_no = idx + 1;
            if line_no < start_l {
                continue;
            }
            if line_no > end_l {
                eof = false;
                break;
            }
            let addition = line.len() + usize::from(!out.is_empty());
            if out.len() + addition > byte_cap {
                if out.is_empty() {
                    let mut cut = byte_cap.min(line.len());
                    while cut > 0 && !line.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    out.push_str(&line[..cut]);
                    actual_end = line_no;
                    truncated = true;
                }
                eof = false;
                break;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
            actual_end = line_no;
        }
        return Ok(json!({
            "ref": manifest.asset_ref(asset.id, Some(start_l)),
            "asset_id": asset.id,
            "url": asset.url,
            "kind": asset.kind,
            "sha256": sha,
            "total_bytes": raw.len(),
            "total_lines": total_lines,
            "line_start": start_l,
            "line_end": actual_end,
            "returned_bytes": out.len(),
            "truncated": truncated,
            "eof": eof || (actual_end >= total_lines && !truncated),
            "encoding": "utf8",
            "text": out,
        }));
    }

    let start = offset.min(raw.len());
    let end = start.saturating_add(byte_cap).min(raw.len());
    let text = String::from_utf8_lossy(&raw[start..end]).into_owned();
    Ok(json!({
        "ref": manifest.asset_ref(asset.id, None),
        "asset_id": asset.id,
        "url": asset.url,
        "kind": asset.kind,
        "sha256": sha,
        "total_bytes": raw.len(),
        "total_lines": total_lines,
        "offset": start,
        "returned_bytes": end - start,
        "next_offset": end,
        "eof": end >= raw.len(),
        "encoding": "utf8",
        "text": text,
    }))
}

fn byte_to_line_col(text: &str, byte_offset: usize) -> (usize, usize) {
    let end = text.floor_char_boundary(byte_offset.min(text.len()));
    let prefix = &text[..end];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = prefix
        .rsplit_once('\n')
        .map(|(_, tail)| tail.chars().count() + 1)
        .unwrap_or_else(|| prefix.chars().count() + 1);
    (line, col)
}

fn extract_snippet(text: &str, match_start: usize, match_end: usize, ctx: usize) -> String {
    let mut start = match_start.saturating_sub(ctx).min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = match_end.saturating_add(ctx).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end].replace(['\r', '\n'], " ")
}

/// Bounded literal or regex search over stored JS assets and/or raw HTTP exchanges.
#[allow(clippy::too_many_arguments)]
const HARD_SEARCH_HIT_CAP: usize = 500;

fn is_binary_asset_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "image" | "img" | "font" | "media" | "audio" | "video" | "wasm" | "binary"
    )
}

fn dynamic_hit_cap(scope_bytes: usize) -> usize {
    if scope_bytes <= 256 * 1024 {
        100
    } else if scope_bytes <= 2 * 1024 * 1024 {
        200
    } else {
        400
    }
}

pub fn search_blobs(
    root: &Path,
    manifest: &WebManifest,
    query: &str,
    use_regex: bool,
    scopes: &[String],
    case_sensitive: bool,
    limit: usize,
    context_chars: usize,
) -> Result<Value, String> {
    let q = query.trim();
    if q.is_empty() || q.chars().count() > 256 {
        return Err("query must be 1..=256 characters".into());
    }
    let pattern = if use_regex {
        RegexBuilder::new(q)
            .case_insensitive(!case_sensitive)
            .size_limit(MAX_REGEX_SIZE_BYTES)
            .build()
            .map_err(|e| format!("Invalid regex: {e}"))?
    } else {
        RegexBuilder::new(&regex::escape(q))
            .case_insensitive(!case_sensitive)
            .size_limit(MAX_REGEX_SIZE_BYTES)
            .build()
            .map_err(|e| format!("Invalid regex: {e}"))?
    };

    let want_all = scopes.is_empty() || scopes.iter().any(|s| s.eq_ignore_ascii_case("all"));
    let want_js_only = !want_all && scopes.iter().any(|s| s.eq_ignore_ascii_case("js"));
    let want_assets = want_all
        || want_js_only
        || scopes
            .iter()
            .any(|s| matches!(s.to_ascii_lowercase().as_str(), "asset" | "assets" | "html" | "json" | "text"));
    let want_req = want_all || scopes.iter().any(|s| s.eq_ignore_ascii_case("request"));
    let want_resp = want_all || scopes.iter().any(|s| s.eq_ignore_ascii_case("response"));

    let asset_matches_scope = |kind: &str| -> bool {
        if want_all {
            return !is_binary_asset_kind(kind);
        }
        if want_js_only && kind.eq_ignore_ascii_case("js") {
            return true;
        }
        scopes.iter().any(|s| {
            s.eq_ignore_ascii_case(kind)
                || (matches!(s.to_ascii_lowercase().as_str(), "asset" | "assets")
                    && !is_binary_asset_kind(kind))
        })
    };

    let corpus_total_bytes: usize = manifest
        .assets
        .iter()
        .filter(|a| a.blob.stored && !is_binary_asset_kind(&a.kind))
        .map(|a| a.blob.len as usize)
        .sum::<usize>()
        .saturating_add(
            manifest
                .exchanges
                .iter()
                .map(|ex| {
                    let req = if ex.request.stored { ex.request.len as usize } else { 0 };
                    let resp = ex
                        .response
                        .as_ref()
                        .filter(|r| r.stored)
                        .map_or(0, |r| r.len as usize);
                    req.saturating_add(resp)
                })
                .sum::<usize>(),
        );

    let scope_total_bytes: usize = manifest
        .assets
        .iter()
        .filter(|a| want_assets && a.blob.stored && asset_matches_scope(&a.kind))
        .map(|a| a.blob.len as usize)
        .sum::<usize>()
        .saturating_add(
            manifest
                .exchanges
                .iter()
                .map(|ex| {
                    let req = if want_req && ex.request.stored {
                        ex.request.len as usize
                    } else {
                        0
                    };
                    let resp = if want_resp {
                        ex.response
                            .as_ref()
                            .filter(|r| r.stored)
                            .map_or(0, |r| r.len as usize)
                    } else {
                        0
                    };
                    req.saturating_add(resp)
                })
                .sum::<usize>(),
        );

    let hit_cap = if limit == 0 {
        dynamic_hit_cap(scope_total_bytes)
    } else {
        limit.clamp(1, HARD_SEARCH_HIT_CAP)
    };
    let ctx = context_chars.clamp(10, 200);
    let max_scan = DEFAULT_SEARCH_SCAN_BYTES.min(HARD_SEARCH_SCAN_BYTES);
    let mut scanned_bytes = 0usize;
    let mut truncated = false;
    let mut blob_errors = 0usize;
    let mut hits = Vec::new();

    if want_assets {
        for asset in &manifest.assets {
            if !asset.blob.stored || !asset_matches_scope(&asset.kind) {
                continue;
            }
            if hits.len() >= hit_cap || scanned_bytes >= max_scan {
                truncated = true;
                break;
            }
            if asset.blob.len as usize > max_scan.saturating_sub(scanned_bytes) {
                truncated = true;
                break;
            }
            let Some(ref sha) = asset.blob.sha256 else {
                continue;
            };
            let Ok(raw) = read_blob(root, sha) else {
                blob_errors = blob_errors.saturating_add(1);
                continue;
            };
            scanned_bytes = scanned_bytes.saturating_add(raw.len());
            let text = String::from_utf8_lossy(&raw);
            for m in pattern.find_iter(&text) {
                if hits.len() >= hit_cap {
                    truncated = true;
                    break;
                }
                let (line, col) = byte_to_line_col(&text, m.start());
                hits.push(json!({
                    "ref": manifest.asset_ref(asset.id, Some(line)),
                    "asset_id": asset.id,
                    "url": asset.url,
                    "line": line,
                    "column": col,
                    "byte_offset": m.start(),
                    "snippet": extract_snippet(&text, m.start(), m.end(), ctx),
                    "sha256": sha,
                }));
            }
        }
    }

    if (want_req || want_resp) && hits.len() < hit_cap && scanned_bytes < max_scan {
        for ex in &manifest.exchanges {
            if hits.len() >= hit_cap || scanned_bytes >= max_scan {
                truncated = true;
                break;
            }
            let parts: [(&str, Option<&BlobRef>); 2] = [
                ("request", want_req.then_some(&ex.request)),
                ("response", want_resp.then_some(ex.response.as_ref()).flatten()),
            ];
            for (part_name, maybe_ref) in parts {
                let Some(bref) = maybe_ref else {
                    continue;
                };
                if !bref.stored {
                    continue;
                }
                if bref.len as usize > max_scan.saturating_sub(scanned_bytes) {
                    truncated = true;
                    break;
                }
                let Some(ref sha) = bref.sha256 else {
                    continue;
                };
                let Ok(raw) = read_blob(root, sha) else {
                    blob_errors = blob_errors.saturating_add(1);
                    continue;
                };
                scanned_bytes = scanned_bytes.saturating_add(raw.len());
                let text = String::from_utf8_lossy(&raw);
                for m in pattern.find_iter(&text) {
                    if hits.len() >= hit_cap {
                        truncated = true;
                        break;
                    }
                    let (line, col) = byte_to_line_col(&text, m.start());
                    hits.push(json!({
                        "ref": manifest.exchange_ref(ex.id),
                        "exchange_id": ex.id,
                        "part": part_name,
                        "url": ex.url,
                        "line": line,
                        "column": col,
                        "byte_offset": m.start(),
                        "snippet": extract_snippet(&text, m.start(), m.end(), ctx),
                        "sha256": sha,
                    }));
                }
            }
        }
    }

    let scope_complete_scan = !truncated && blob_errors == 0;
    let complete_scan = scope_complete_scan && scanned_bytes >= corpus_total_bytes;
    let mut scanned_scopes: Vec<&str> = Vec::new();
    if want_all {
        scanned_scopes.push("assets");
    } else if want_assets {
        scanned_scopes.push("js");
    }
    if want_req {
        scanned_scopes.push("request");
    }
    if want_resp {
        scanned_scopes.push("response");
    }
    let mut out = json!({
        "target": manifest.target_key,
        "query": q,
        "regex": use_regex,
        "scanned_bytes": scanned_bytes,
        "scope_total_bytes": scope_total_bytes,
        "corpus_total_bytes": corpus_total_bytes,
        "hit_cap": hit_cap,
        "dynamic_limit": limit == 0,
        "scanned_scopes": scanned_scopes,
        "blob_errors": blob_errors,
        "scope_complete_scan": scope_complete_scan,
        "complete_scan": complete_scan,
        "truncated": truncated,
        "count": hits.len(),
        "hits": hits,
    });
    if truncated {
        out["note"] = json!("Scan stopped at byte or hit limit; absent matches do NOT prove the query does not exist in unscanned blobs.");
    } else if blob_errors > 0 {
        out["note"] = json!("One or more blobs could not be read; absent matches do NOT prove the query does not exist in unreadable blobs.");
    } else if !complete_scan {
        out["note"] = json!("Only the requested scopes were scanned; unscanned corpus bytes exist outside these scopes.");
    }
    Ok(out)
}

/// Runs static route + script + source-map extraction across stored JS assets.
pub fn extract_routes(
    root: &Path,
    manifest: &WebManifest,
    asset_id: Option<u64>,
) -> Result<Value, String> {
    let mut scanned_assets = 0usize;
    let mut scanned_bytes = 0usize;
    let mut truncated = false;
    let mut unverified_paths = BTreeSet::new();
    let mut parameterized_routes = BTreeSet::new();
    let mut scripts = BTreeSet::new();
    let mut source_maps = BTreeSet::new();

    for asset in &manifest.assets {
        if let Some(id) = asset_id
            && asset.id != id
        {
            continue;
        }
        if asset.kind != "js" || !asset.blob.stored {
            continue;
        }
        if scanned_assets >= EXTRACT_ROUTES_MAX_ASSETS || scanned_bytes >= DEFAULT_SEARCH_SCAN_BYTES {
            truncated = true;
            break;
        }
        let Some(ref sha) = asset.blob.sha256 else {
            continue;
        };
        let Ok(raw) = read_blob(root, sha) else {
            continue;
        };
        scanned_assets += 1;
        scanned_bytes = scanned_bytes.saturating_add(raw.len());
        let text = String::from_utf8_lossy(&raw);
        let ex = recon_probe::extract_from_script(&text);
        unverified_paths.extend(ex.unverified_paths);
        parameterized_routes.extend(ex.parameterized_routes);
        scripts.extend(ex.scripts);
        source_maps.extend(extract_source_map_urls(&text, &asset.url));
    }

    let mut out = json!({
        "target": manifest.target_key,
        "scanned_assets": scanned_assets,
        "scanned_bytes": scanned_bytes,
        "unverified_paths": unverified_paths,
        "parameterized_routes": parameterized_routes,
        "scripts": scripts,
        "source_maps": source_maps,
        "truncated": truncated,
    });
    if truncated {
        out["note"] = json!("Extraction stopped at asset or byte limit (truncated); results shown above are partial.");
    }
    Ok(out)
}

/// Paginated index listing over exchanges, assets, and refs in one target manifest.
#[allow(clippy::too_many_arguments)]
pub fn index_manifest(
    manifest: &WebManifest,
    kind: &str,
    host_filter: Option<&str>,
    asset_kind: Option<&str>,
    discovery: Option<&str>,
    status: Option<&str>,
    url_contains: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value, String> {
    if !matches!(kind, "all" | "exchanges" | "assets" | "refs") {
        return Err(format!("Unknown index kind '{kind}'"));
    }
    let cap = limit.clamp(1, 16384);
    let url_q = url_contains.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let host_q = host_filter.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let want_ex = matches!(kind, "all" | "exchanges");
    let want_as = matches!(kind, "all" | "assets");
    let want_ref = matches!(kind, "all" | "refs");

    let matches_url = |u: &str| {
        if !url_q.is_empty() && !u.to_ascii_lowercase().contains(&url_q) {
            return false;
        }
        if !host_q.is_empty() {
            let h = Url::parse(u)
                .ok()
                .and_then(|p| p.host_str().map(|s| s.to_ascii_lowercase()))
                .unwrap_or_default();
            if h != host_q {
                return false;
            }
        }
        true
    };

    let exchanges: Vec<Value> = if want_ex {
        manifest
            .exchanges
            .iter()
            .filter(|e| matches_url(&e.url))
            .skip(offset)
            .take(cap)
            .map(|e| {
                json!({
                    "ref": manifest.exchange_ref(e.id),
                    "id": e.id,
                    "method": e.method,
                    "url": e.url,
                    "status": e.status,
                    "captured_at": e.captured_at,
                    "request_len": e.request.len,
                    "response_len": e.response.as_ref().map(|r| r.len),
                    "complete": e.request.complete && e.response.as_ref().is_none_or(|r| r.complete),
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let assets: Vec<Value> = if want_as {
        manifest
            .assets
            .iter()
            .filter(|a| {
                matches_url(&a.url)
                    && asset_kind.is_none_or(|k| a.kind.eq_ignore_ascii_case(k))
                    && discovery.is_none_or(|d| a.discovery.eq_ignore_ascii_case(d))
            })
            .skip(offset)
            .take(cap)
            .map(|a| {
                json!({
                    "ref": manifest.asset_ref(a.id, None),
                    "id": a.id,
                    "url": a.url,
                    "kind": a.kind,
                    "discovery": a.discovery,
                    "host_scope": a.host_scope,
                    "inline": a.inline,
                    "sha256": a.blob.sha256,
                    "len": a.blob.len,
                    "page_url": a.page_url,
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let refs: Vec<Value> = if want_ref {
        manifest
            .refs
            .iter()
            .filter(|r| {
                matches_url(&r.url)
                    && discovery.is_none_or(|d| r.discovery.eq_ignore_ascii_case(d))
                    && status.is_none_or(|s| r.status.eq_ignore_ascii_case(s))
            })
            .skip(offset)
            .take(cap)
            .map(|r| {
                json!({
                    "id": r.id,
                    "url": r.url,
                    "host_scope": r.host_scope,
                    "discovery": r.discovery,
                    "status": r.status,
                    "asset_id": r.asset_id,
                    "error": r.error,
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(json!({
        "target": manifest.target_key,
        "kind": kind,
        "offset": offset,
        "limit": cap,
        "exchanges": exchanges,
        "assets": assets,
        "refs": refs,
    }))
}

/// Metadata-only search across all target manifests in `<root>/targets/`.
pub fn find_across_targets(
    root: &Path,
    query: Option<&str>,
    asset_kind: Option<&str>,
    discovery: Option<&str>,
    status: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    let manifests = list_manifests(root)?;
    let q = query.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let has_filter = !q.is_empty() || asset_kind.is_some() || discovery.is_some() || status.is_some();
    if !has_filter {
        let targets: Vec<Value> = manifests.iter().take(limit.clamp(1, 100)).map(|m| m.stats_json()).collect();
        return Ok(json!({
            "storage": "project_web_memory",
            "total_targets": manifests.len(),
            "targets": targets,
            "hits": [],
        }));
    }

    let cap = limit.clamp(1, 100);
    let mut hits = Vec::new();
    for m in &manifests {
        if hits.len() >= cap {
            break;
        }
        let target_matches = !q.is_empty() && m.target_key.contains(&q);
        for ex in &m.exchanges {
            if hits.len() >= cap {
                break;
            }
            if asset_kind.is_some() || discovery.is_some() || status.is_some() {
                continue;
            }
            let req_sha_hit = ex
                .request
                .sha256
                .as_deref()
                .is_some_and(|s| s.starts_with(&q));
            let resp_sha_hit = ex
                .response
                .as_ref()
                .and_then(|r| r.sha256.as_deref())
                .is_some_and(|s| s.starts_with(&q));
            if target_matches || ex.url.to_ascii_lowercase().contains(&q) || req_sha_hit || resp_sha_hit {
                hits.push(json!({
                    "target": m.target_key,
                    "ref": m.exchange_ref(ex.id),
                    "kind": "exchange",
                    "url": ex.url,
                    "method": ex.method,
                    "status": ex.status,
                }));
            }
        }
        for a in &m.assets {
            if hits.len() >= cap {
                break;
            }
            if status.is_some() {
                continue;
            }
            if let Some(ak) = asset_kind
                && !a.kind.eq_ignore_ascii_case(ak)
            {
                continue;
            }
            if let Some(d) = discovery
                && !a.discovery.eq_ignore_ascii_case(d)
            {
                continue;
            }
            let sha_hit = a.blob.sha256.as_deref().is_some_and(|s| s.starts_with(&q));
            if q.is_empty() || target_matches || a.url.to_ascii_lowercase().contains(&q) || sha_hit {
                hits.push(json!({
                    "target": m.target_key,
                    "ref": m.asset_ref(a.id, None),
                    "kind": "asset",
                    "asset_kind": a.kind,
                    "discovery": a.discovery,
                    "url": a.url,
                    "sha256": a.blob.sha256,
                    "len": a.blob.len,
                }));
            }
        }
        for r in &m.refs {
            if hits.len() >= cap {
                break;
            }
            if asset_kind.is_some() {
                continue;
            }
            if let Some(d) = discovery
                && !r.discovery.eq_ignore_ascii_case(d)
            {
                continue;
            }
            if let Some(s) = status
                && !r.status.eq_ignore_ascii_case(s)
            {
                continue;
            }
            if q.is_empty() || target_matches || r.url.to_ascii_lowercase().contains(&q) {
                hits.push(json!({
                    "target": m.target_key,
                    "kind": "ref",
                    "ref_id": r.id,
                    "discovery": r.discovery,
                    "status": r.status,
                    "url": r.url,
                    "asset_id": r.asset_id,
                }));
            }
        }
    }

    Ok(json!({
        "storage": "project_web_memory",
        "count": hits.len(),
        "hits": hits,
    }))
}

/// Parameters for [`fetch_web_assets_blocking`].
#[derive(Clone, Debug)]
pub struct FetchAssetsParams {
    pub target: String,
    pub include_cdn: bool,
    /// Optional alternative to `include_cdn`: when set, only fetch assets
    /// hosted on this specific CDN hostname (still enforcing SSRF/port guards).
    pub cdn_host: Option<String>,
    pub include_source_maps: bool,
    pub follow_nested: bool,
    pub max_depth: u8,
    pub max_assets: usize,
    pub dry_run: bool,
    pub explicit_urls: Vec<String>,
}

fn normalize_cdn_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?.host_str()?.to_owned()
    } else {
        trimmed
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(trimmed)
            .split(':')
            .next()
            .unwrap_or(trimmed)
            .to_owned()
    };
    let clean = parsed.trim_matches(['[', ']']).to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

fn url_matches_host(raw_url: &str, host: &str) -> bool {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase()))
        .is_some_and(|h| h == host)
}

/// Fetches unauthenticated external JS / source map assets referenced by a target manifest,
/// enforcing SSRF guards on every redirect hop and never sending Cookie/Authorization headers.
pub fn fetch_web_assets_blocking(root: &Path, params: FetchAssetsParams) -> Result<Value, String> {
    let now_ts = now_unix_secs();
    let mut manifest = load_or_create_manifest(root, &params.target, now_ts)?;
    if !params.dry_run {
        ensure_web_root(root)?;
    }
    let cdn_host_filter = params.cdn_host.as_deref().and_then(normalize_cdn_host);
    let effective_include_cdn = params.include_cdn || cdn_host_filter.is_some();
    let max_assets = if params.max_assets == 0 {
        usize::MAX
    } else {
        params.max_assets
    };
    let max_depth = params.max_depth.clamp(1, MAX_WEB_FETCH_DEPTH);
    // Generous 5-minute safety deadline so large targets complete in one call.
    let deadline = Instant::now() + Duration::from_secs(300);

    // Build initial candidate queue preserving full WebRef lineage metadata.
    // Page refs start at depth 0 so max_depth=1 fetches page refs + direct nested chunks.
    #[derive(Clone)]
    struct Candidate {
        url: String,
        depth: u8,
        discovery: String,
        page_url: Option<String>,
        parent_exchange_id: Option<u64>,
        parent_asset_id: Option<u64>,
        ref_id: Option<u64>,
    }

    enum FetchedOutcome {
        Rejected {
            status: &'static str,
            reason: String,
        },
        DryWouldFetch {
            host_scope: &'static str,
        },
        SkippedContentType {
            ct: Option<String>,
        },
        Fetched {
            final_url: String,
            kind: &'static str,
            host_scope: &'static str,
            status_code: u16,
            ct: Option<String>,
            sha256: String,
            body_len: usize,
            framed: Vec<u8>,
            nested_urls: Vec<String>,
            source_map_urls: Vec<String>,
        },
    }

    let mut asset_url_to_id: HashMap<String, u64> = HashMap::with_capacity(manifest.assets.len());
    for a in &manifest.assets {
        asset_url_to_id.insert(a.url.clone(), a.id);
    }

    let target_key = manifest.target_key.clone();
    let dns_cache: Mutex<HashMap<(String, u16, bool), FetchUrlResolved>> =
        Mutex::new(HashMap::new());
    let resolve_cached = |candidate_url: &str| -> FetchUrlResolved {
        if let Ok(parsed) = Url::parse(candidate_url.trim())
            && let Some(host) = parsed.host_str()
            && matches!(parsed.scheme(), "http" | "https")
            && parsed.username().is_empty()
            && parsed.password().is_none()
        {
            let host_lc = host.trim_matches(['[', ']']).to_ascii_lowercase();
            let port = parsed.port_or_known_default().unwrap_or(0);
            let cache_key = (host_lc, port, effective_include_cdn);
            if let Some(cached) = dns_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&cache_key)
                .cloned()
            {
                return cached;
            }
            let resolved = resolve_and_classify_fetch_url(
                &target_key,
                candidate_url,
                effective_include_cdn,
            );
            dns_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(cache_key, resolved.clone());
            return resolved;
        }
        resolve_and_classify_fetch_url(
            &target_key,
            candidate_url,
            effective_include_cdn,
        )
    };

    let mut queue: Vec<Candidate> = Vec::new();
    let mut seen_urls: BTreeSet<String> = BTreeSet::new();

    let explicit_only = params
        .explicit_urls
        .iter()
        .any(|u| !u.trim().is_empty());
    let mut preexisting_non_explicit: BTreeSet<String> = BTreeSet::new();

    if explicit_only {
        for r in &manifest.refs {
            preexisting_non_explicit.insert(r.url.clone());
        }
    } else {
        for r in &manifest.refs {
            if let Some(ref host) = cdn_host_filter
                && !url_matches_host(&r.url, host)
            {
                continue;
            }
            if matches!(r.status.as_str(), "pending" | "skipped_policy" | "failed")
                && seen_urls.insert(r.url.clone())
            {
                queue.push(Candidate {
                    url: r.url.clone(),
                    depth: if r.discovery == "nested_chunk" { 1 } else { 0 },
                    discovery: r.discovery.clone(),
                    page_url: r.page_url.clone(),
                    parent_exchange_id: r.parent_exchange_id,
                    parent_asset_id: r.parent_asset_id,
                    ref_id: Some(r.id),
                });
            }
        }
    }
    for u in &params.explicit_urls {
        let trimmed = u.trim();
        if !trimmed.is_empty() && seen_urls.insert(trimmed.to_owned()) {
            let ref_id = if params.dry_run {
                None
            } else {
                let scope = match classify_fetch_url(&manifest.target_key, trimmed, true) {
                    FetchUrlClass::SameHost => "same_host",
                    _ => "cdn",
                };
                upsert_ref(&mut manifest, trimmed, scope, "explicit_url", None, None, None, now_ts).0
            };
            queue.push(Candidate {
                url: trimmed.to_owned(),
                depth: 0,
                discovery: "explicit_url".into(),
                page_url: None,
                parent_exchange_id: None,
                parent_asset_id: None,
                ref_id,
            });
        }
    }

    let mut planned = 0usize;
    let mut fetched = 0usize;
    let mut already_captured = 0usize;
    let mut skipped_policy = 0usize;
    let mut skipped_ssrf = 0usize;
    let mut skipped_content_type = 0usize;
    let mut oversize = 0usize;
    let mut failed = 0usize;
    let mut created_assets = Vec::new();
    let mut notes = Vec::new();
    let mut dry_plan = Vec::new();

    let mut auto_passes = 0usize;
    let mut idx = 0usize;
    loop {
        auto_passes += 1;
        let fetched_before = fetched;
        let captured_before = already_captured;
        while idx < queue.len() && fetched < max_assets {
            if Instant::now() >= deadline {
                notes.push(
                    "Fetch time budget (300s) reached; call again to resume remaining_pending"
                        .to_owned(),
                );
                break;
            }

            let remaining_budget = max_assets.saturating_sub(fetched);
            let wave_cap = if params.dry_run {
                MAX_WEB_FETCH_WAVE
            } else {
                remaining_budget.min(MAX_WEB_FETCH_WAVE)
            };
            let mut wave: Vec<Candidate> = Vec::with_capacity(wave_cap);
            while idx < queue.len() && wave.len() < wave_cap {
                let cand = queue[idx].clone();
                idx += 1;
                planned += 1;
                if let Some(&existing_id) = asset_url_to_id.get(&cand.url) {
                    already_captured += 1;
                    if !params.dry_run {
                        mark_refs_captured(&mut manifest, &cand.url, existing_id, now_ts);
                    }
                    continue;
                }
                wave.push(cand);
            }
            if wave.is_empty() {
                continue;
            }

            let process_one = |cand: &Candidate| -> FetchedOutcome {
                let resolved = resolve_cached(&cand.url);
                let (host_scope, initial_addrs) = match resolved {
                    FetchUrlResolved::Allowed { host_scope, addrs } => (host_scope, addrs),
                    FetchUrlResolved::Rejected { status, reason } => {
                        return FetchedOutcome::Rejected { status, reason };
                    }
                };
                if params.dry_run {
                    return FetchedOutcome::DryWouldFetch { host_scope };
                }
                match fetch_one_with_redirects(
                    &target_key,
                    &cand.url,
                    initial_addrs,
                    effective_include_cdn,
                    deadline,
                ) {
                    Ok((final_url, status_code, ct, body)) => {
                        let is_map = params.include_source_maps
                            && is_source_map_response(ct.as_deref(), &final_url);
                        let is_js = is_js_response(ct.as_deref(), &final_url);
                        if !is_js && !is_map {
                            return FetchedOutcome::SkippedContentType { ct };
                        }
                        let kind = if is_map { "source_map" } else { "js" };
                        let sha256 = sha256_hex(&body);
                        let framed = encode_blob_framed(&body);
                        let mut nested_urls = Vec::new();
                        let mut source_map_urls = Vec::new();
                        if kind == "js" {
                            let script = String::from_utf8_lossy(&body);
                            if params.follow_nested && cand.depth < max_depth {
                                nested_urls = extract_nested_script_urls(&script, &final_url);
                            }
                            if params.include_source_maps {
                                source_map_urls = extract_source_map_urls(&script, &final_url);
                            }
                        }
                        FetchedOutcome::Fetched {
                            final_url,
                            kind,
                            host_scope,
                            status_code,
                            ct,
                            sha256,
                            body_len: body.len(),
                            framed,
                            nested_urls,
                            source_map_urls,
                        }
                    }
                    Err((status, reason)) => FetchedOutcome::Rejected { status, reason },
                }
            };

            let outcomes: Vec<FetchedOutcome> = if wave.len() == 1 || params.dry_run {
                wave.iter().map(process_one).collect()
            } else {
                let workers = resource_pool::clamp_worker_threads(wave.len())
                    .min(MAX_WEB_FETCH_CONCURRENCY)
                    .min(wave.len());
                let slots: Vec<Mutex<Option<FetchedOutcome>>> =
                    (0..wave.len()).map(|_| Mutex::new(None)).collect();
                let sched: Mutex<(VecDeque<usize>, HashMap<String, usize>)> =
                    Mutex::new(((0..wave.len()).collect(), HashMap::new()));
                let slot_ready = std::sync::Condvar::new();
                let wave_ref = &wave;
                let host_of = |i: usize| -> String {
                    Url::parse(&wave_ref[i].url)
                        .ok()
                        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                        .unwrap_or_default()
                };
                let run_worker = || loop {
                    let (idx_i, host_key) = {
                        let mut guard = sched.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if guard.0.is_empty() {
                                return;
                            }
                            let next_pos = guard.0.iter().position(|&idx_i| {
                                let h = host_of(idx_i);
                                guard.1.get(&h).copied().unwrap_or(0) < MAX_WEB_FETCH_PER_HOST
                            });
                            if let Some(pos) = next_pos {
                                let Some(idx_i) = guard.0.remove(pos) else {
                                    continue;
                                };
                                let h = host_of(idx_i);
                                *guard.1.entry(h.clone()).or_insert(0) += 1;
                                break (idx_i, h);
                            }
                            let (g, _) = slot_ready
                                .wait_timeout(guard, Duration::from_millis(50))
                                .unwrap_or_else(|e| e.into_inner());
                            guard = g;
                        }
                    };
                    let outcome = process_one(&wave_ref[idx_i]);
                    {
                        let mut guard = sched.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(c) = guard.1.get_mut(&host_key) {
                            *c = c.saturating_sub(1);
                        }
                        slot_ready.notify_all();
                    }
                    *slots[idx_i].lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
                };
                std::thread::scope(|s| {
                    for wid in 0..workers.saturating_sub(1) {
                        let _ = resource_pool::spawn_managed_scoped(
                            s,
                            resource_pool::ThreadClass::Io,
                            format!("kibo-web-fetch-{wid}"),
                            run_worker,
                        );
                    }
                    run_worker();
                });
                slots
                    .into_iter()
                    .filter_map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
                    .collect()
            };

            if !params.dry_run {
                let mut blobs_to_write: Vec<(String, Vec<u8>)> = Vec::new();
                for o in &outcomes {
                    if let FetchedOutcome::Fetched {
                        sha256,
                        body_len,
                        framed,
                        ..
                    } = o
                        && *body_len <= MAX_WEB_BLOB_BYTES
                    {
                        blobs_to_write.push((sha256.clone(), framed.clone()));
                    }
                }
                write_unique_blobs_parallel(root, blobs_to_write)?;
            }

            let mut stopped_at_limit = false;
            for (cand, outcome) in wave.into_iter().zip(outcomes) {
                let candidate_url = cand.url;
                let depth = cand.depth;
                match outcome {
                    FetchedOutcome::Rejected { status, reason } => {
                        match status {
                            "oversize" => oversize += 1,
                            "skipped_ssrf" => skipped_ssrf += 1,
                            "skipped_policy" => skipped_policy += 1,
                            _ => failed += 1,
                        }
                        if params.dry_run {
                            dry_plan.push(json!({"url": candidate_url, "status": status, "reason": reason}));
                        } else {
                            set_ref_status(&mut manifest, &candidate_url, status, Some(reason), now_ts);
                        }
                    }
                    FetchedOutcome::DryWouldFetch { host_scope } => {
                        dry_plan.push(json!({"url": candidate_url, "status": "would_fetch", "host_scope": host_scope}));
                    }
                    FetchedOutcome::SkippedContentType { ct } => {
                        skipped_content_type += 1;
                        set_ref_status(
                            &mut manifest,
                            &candidate_url,
                            "skipped_content_type",
                            Some(format!("Unexpected content-type {:?}", ct)),
                            now_ts,
                        );
                    }
                    FetchedOutcome::Fetched {
                        final_url,
                        kind,
                        host_scope,
                        status_code,
                        ct,
                        sha256,
                        body_len,
                        nested_urls,
                        source_map_urls,
                        ..
                    } => {
                        if body_len > MAX_WEB_BLOB_BYTES {
                            oversize += 1;
                            set_ref_status(
                                &mut manifest,
                                &candidate_url,
                                "oversize",
                                Some("blob_too_large".into()),
                                now_ts,
                            );
                            continue;
                        }
                        let (id, changed) = match commit_prepared_asset(
                            &mut manifest,
                            PreparedAssetMeta {
                                url: &candidate_url,
                                final_url: &final_url,
                                kind,
                                discovery: &cand.discovery,
                                host_scope,
                                source: "http_fetch",
                                inline: false,
                                page_url: cand.page_url.clone(),
                                parent_exchange_id: cand.parent_exchange_id,
                                parent_asset_id: cand.parent_asset_id,
                                ref_id: cand.ref_id,
                                http_status: Some(status_code),
                                content_type: ct,
                                now_ts,
                            },
                            &sha256,
                            |m| prestored_blob_ref(m, &sha256, body_len as u64),
                        )? {
                            (None, _, reason) => {
                                notes.push(format!("Stopped at limit: {}", reason.unwrap_or("quota")));
                                stopped_at_limit = true;
                                break;
                            }
                            (Some(id), changed, _) => (id, changed),
                        };
                        asset_url_to_id.insert(candidate_url.clone(), id);
                        fetched += 1;
                        mark_refs_captured(&mut manifest, &candidate_url, id, now_ts);
                        if !changed {
                            continue;
                        }
                        created_assets.push(id);

                        for nested in nested_urls {
                            let scope = match classify_fetch_url(&manifest.target_key, &nested, true) {
                                FetchUrlClass::SameHost => "same_host",
                                _ => "cdn",
                            };
                            let (rid, _, rlim) = upsert_ref(
                                &mut manifest,
                                &nested,
                                scope,
                                "nested_chunk",
                                None,
                                None,
                                Some(id),
                                now_ts,
                            );
                            if let Some(lim) = rlim {
                                notes.push(format!("Stopped adding nested refs at limit: {lim}"));
                                break;
                            }
                            if seen_urls.insert(nested.clone()) {
                                queue.push(Candidate {
                                    url: nested,
                                    depth: depth + 1,
                                    discovery: "nested_chunk".into(),
                                    page_url: None,
                                    parent_exchange_id: None,
                                    parent_asset_id: Some(id),
                                    ref_id: rid,
                                });
                            }
                        }
                        for sm in source_map_urls {
                            let scope = match classify_fetch_url(&manifest.target_key, &sm, true) {
                                FetchUrlClass::SameHost => "same_host",
                                _ => "cdn",
                            };
                            let (rid, _, rlim) = upsert_ref(
                                &mut manifest,
                                &sm,
                                scope,
                                "source_map",
                                None,
                                None,
                                Some(id),
                                now_ts,
                            );
                            if let Some(lim) = rlim {
                                notes.push(format!("Stopped adding source map refs at limit: {lim}"));
                                break;
                            }
                            if seen_urls.insert(sm.clone()) {
                                queue.push(Candidate {
                                    url: sm,
                                    depth: depth.saturating_add(1),
                                    discovery: "source_map".into(),
                                    page_url: None,
                                    parent_exchange_id: None,
                                    parent_asset_id: Some(id),
                                    ref_id: rid,
                                });
                            }
                        }
                    }
                }
            }
            if stopped_at_limit {
                break;
            }
        }

        // Automatically re-queue and fetch any remaining_pending refs discovered
        // during the pass, stopping cleanly if no progress was made or limits hit.
        if params.dry_run || fetched >= max_assets || Instant::now() >= deadline {
            break;
        }
        let made_progress = fetched > fetched_before || already_captured > captured_before;
        if !made_progress {
            break;
        }
        let mut refilled = 0usize;
        for r in &manifest.refs {
            if r.status != "pending" {
                continue;
            }
            if explicit_only && preexisting_non_explicit.contains(&r.url) {
                continue;
            }
            if let Some(ref host) = cdn_host_filter
                && !url_matches_host(&r.url, host)
            {
                continue;
            }
            if seen_urls.insert(r.url.clone()) {
                queue.push(Candidate {
                    url: r.url.clone(),
                    depth: if r.discovery == "nested_chunk" { 1 } else { 0 },
                    discovery: r.discovery.clone(),
                    page_url: r.page_url.clone(),
                    parent_exchange_id: r.parent_exchange_id,
                    parent_asset_id: r.parent_asset_id,
                    ref_id: Some(r.id),
                });
                refilled += 1;
            }
        }
        if refilled == 0 {
            break;
        }
    }

    if !params.dry_run {
        save_manifest(root, &mut manifest)?;
    }

    let remaining_pending = manifest
        .refs
        .iter()
        .filter(|r| r.status == "pending")
        .count();

    let mut out = json!({
        "action": "collect_js",
        "target": manifest.target_key,
        "cdn_host": cdn_host_filter,
        "fetch_all": max_assets == usize::MAX,
        "auto_passes": auto_passes,
        "dry_run": params.dry_run,
        "planned": planned,
        "fetched": fetched,
        "already_captured": already_captured,
        "skipped_policy": skipped_policy,
        "skipped_ssrf": skipped_ssrf,
        "skipped_content_type": skipped_content_type,
        "oversize": oversize,
        "failed": failed,
        "assets": created_assets,
        "remaining_pending": remaining_pending,
        "has_more": remaining_pending > 0,
        "notes": notes,
    });
    if params.dry_run {
        out["plan"] = json!(dry_plan);
    }
    Ok(out)
}

fn set_ref_status(
    manifest: &mut WebManifest,
    url: &str,
    status: &str,
    error: Option<String>,
    now_ts: u64,
) {
    let mut found = false;
    for r in &mut manifest.refs {
        if r.url == url {
            r.status = status.to_owned();
            r.error = error.clone();
            r.last_attempt_at = Some(now_ts);
            found = true;
        }
    }
    if !found && manifest.refs.len() < MAX_WEB_REFS_PER_TARGET {
        let id = manifest.next_ref_id;
        manifest.next_ref_id = manifest.next_ref_id.saturating_add(1);
        manifest.refs.push(WebRef {
            id,
            url: url.to_owned(),
            host_scope: "unknown".into(),
            discovery: "explicit_url".into(),
            page_url: None,
            parent_exchange_id: None,
            parent_asset_id: None,
            status: status.to_owned(),
            asset_id: None,
            error,
            first_seen_at: now_ts,
            last_attempt_at: Some(now_ts),
        });
    }
}

fn fetch_one_with_redirects(
    target_host: &str,
    start_url: &str,
    initial_addrs: Vec<std::net::SocketAddr>,
    include_cdn: bool,
    deadline: Instant,
) -> Result<(String, u16, Option<String>, Vec<u8>), (&'static str, String)> {
    let mut current = start_url.to_owned();
    let mut next_addrs = Some(initial_addrs);
    for hop in 0..=5u8 {
        if Instant::now() >= deadline {
            return Err(("failed", "Fetch time budget (300s) reached".into()));
        }
        let addrs = if let Some(pinned) = next_addrs.take() {
            pinned
        } else {
            match resolve_and_classify_fetch_url(target_host, &current, include_cdn) {
                FetchUrlResolved::Allowed { addrs, .. } => addrs,
                FetchUrlResolved::Rejected { status, reason } => return Err((status, reason)),
            }
        };
        let parsed = Url::parse(&current).map_err(|e| ("failed", format!("Invalid URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or(("failed", "Missing host".to_owned()))?
            .to_owned();
        let https = parsed.scheme() == "https";
        let port = parsed.port_or_known_default().unwrap_or(if https { 443 } else { 80 });
        let service = HttpService::new(host.clone(), port, https);
        let path_q = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        let host_header = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host,
        };
        let req_raw = format!(
            "GET {path_q} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Kibo-WebMemory/1\r\nAccept: */*\r\nAccept-Encoding: gzip, br, deflate\r\nConnection: close\r\n\r\n"
        );
        let req = HttpMessage::new(req_raw.into_bytes());
        let resp_envelope = send_http1_pinned_bounded(
            &addrs,
            &service,
            &req,
            MAX_WEB_BLOB_BYTES,
            Duration::from_secs(10),
            Duration::from_secs(20),
        )
        .map_err(|e| {
            if e.starts_with("oversize:") {
                ("oversize", e)
            } else {
                ("failed", e)
            }
        })?;

        if resp_envelope.state == BodyState::LimitReached {
            return Err(("oversize", "Response body exceeds MAX_WEB_BLOB_BYTES".into()));
        }
        let resp = resp_envelope.message;
        let status = resp.status_code();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == 5 {
                return Err(("failed", "Too many redirects".into()));
            }
            let loc = resp
                .header("Location")
                .ok_or(("failed", "Redirect without Location header".to_owned()))?;
            let next = parsed
                .join(loc.trim())
                .map_err(|e| ("failed", format!("Invalid redirect URL: {e}")))?;
            current = next.to_string();
            continue;
        }
        if !(200..=299).contains(&status) {
            return Err(("failed", format!("HTTP status {status}")));
        }
        if let Some(cl) = resp
            .header("Content-Length")
            .and_then(|s| s.trim().parse::<u64>().ok())
            && cl > MAX_WEB_BLOB_BYTES as u64
        {
            return Err(("oversize", format!("Content-Length {cl} exceeds limit")));
        }
        let (ct, body) = decoded_http_body_strict(resp.raw())?;
        if body.len() > MAX_WEB_BLOB_BYTES {
            return Err(("oversize", "Decoded body exceeds MAX_WEB_BLOB_BYTES".into()));
        }
        return Ok((current, status, ct, body));
    }
    Err(("failed", "Too many redirects".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_round_trip_dedup_corruption_and_oversize_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        ensure_web_root(root).unwrap();

        let data = b"function hello() { return 'world'; }".repeat(50);
        let (sha, len) = store_blob(root, &data).unwrap();
        assert_eq!(len, data.len() as u64);
        assert_eq!(read_blob(root, &sha).unwrap(), data);

        // Corrupt 1 byte -> must return "Corrupt blob".
        let p = blob_path(root, &sha).unwrap();
        let mut framed = fs::read(&p).unwrap();
        let last = framed.len() - 1;
        framed[last] ^= 0xFF;
        fs::write(&p, framed).unwrap();
        assert_eq!(read_blob(root, &sha).unwrap_err(), "Corrupt blob");

        // Small incompressible bytes stored raw (flags = 0).
        let tiny = b"ab";
        let (sha_t, _) = store_blob(root, tiny).unwrap();
        assert_eq!(read_blob(root, &sha_t).unwrap(), tiny);

        // Oversize rejected.
        let huge = vec![0u8; MAX_WEB_BLOB_BYTES + 1];
        assert_eq!(store_blob(root, &huge).unwrap_err(), "blob_too_large");
    }

    #[test]
    fn manifest_round_trip_idempotent_capture_and_extract_js() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("https://shop.test", 100).unwrap();

        let req = b"GET /home HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer secret123\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc\r\n\r\n<html><head><script src=\"/assets/app.js\"></script></head><body><script>const x='/api/pay';</script></body></html>";

        let (id1, created1, _) = record_exchange(
            root,
            &mut m,
            "proxy_history",
            "history:1",
            "GET",
            "https://shop.test/home",
            Some(200),
            req,
            Some(resp),
            100,
        )
        .unwrap();
        assert!(created1);
        let ex_id = id1.unwrap();

        // Duplicate source_key is skipped (idempotent).
        let (_, created2, _) = record_exchange(
            root,
            &mut m,
            "proxy_history",
            "history:1",
            "GET",
            "https://shop.test/home",
            Some(200),
            req,
            Some(resp),
            101,
        )
        .unwrap();
        assert!(!created2);

        let (assets_n, refs_n, _) = extract_js_from_exchange(root, &mut m, ex_id, false, 102).unwrap();
        assert_eq!(assets_n, 1);
        assert_eq!(refs_n, 1);
        save_manifest(root, &mut m).unwrap();

        let reloaded = load_manifest(root, "shop.test").unwrap();
        assert_eq!(reloaded.exchanges.len(), 1);
        assert_eq!(reloaded.assets.len(), 1);
        assert_eq!(reloaded.refs.len(), 1);
        assert_eq!(reloaded.refs[0].url, "https://shop.test/assets/app.js");

        // Header redaction default on vs off.
        let red = read_exchange_part(root, &reloaded, ex_id, "request", 0, 4096, true).unwrap();
        assert!(red["headers"].as_str().unwrap().contains("Authorization: [REDACTED]"));
        let raw = read_exchange_part(root, &reloaded, ex_id, "request", 0, 4096, false).unwrap();
        assert!(raw["headers"].as_str().unwrap().contains("Bearer secret123"));

        // Search inside JS asset (scoped: corpus_total_bytes > scanned_bytes because exchange also exists).
        let srch = search_blobs(root, &reloaded, "/api/pay", false, &["js".into()], false, 10, 40).unwrap();
        assert_eq!(srch["count"], 1);
        assert_eq!(srch["hits"][0]["line"], 1);
        assert_eq!(srch["scope_complete_scan"], true);
        assert_eq!(srch["complete_scan"], false);
        assert!(srch["corpus_total_bytes"].as_u64().unwrap() > srch["scanned_bytes"].as_u64().unwrap());

        // Dynamic limit (limit=0) + default all-corpus scan finds tokens across assets and exchanges.
        let full = search_blobs(root, &reloaded, "/api/pay", false, &[], false, 0, 40).unwrap();
        assert_eq!(full["dynamic_limit"], true);
        assert_eq!(full["hit_cap"], 100);
        assert_eq!(full["complete_scan"], true);
        assert_eq!(full["scanned_bytes"], full["corpus_total_bytes"]);

        // Read asset by line range.
        let slice = read_asset_slice(root, &reloaded, Some(1), None, 0, 4096, Some(1), Some(5)).unwrap();
        assert!(slice["text"].as_str().unwrap().contains("/api/pay"));
    }

    #[test]
    fn find_across_targets_searches_metadata_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("alpha.test", 10).unwrap();
        record_asset(
            root,
            &mut m,
            "https://cdn.example.com/bundle.js",
            "https://cdn.example.com/bundle.js",
            "js",
            "script_src",
            "cdn",
            "http_fetch",
            false,
            None,
            None,
            None,
            None,
            Some(200),
            Some("application/javascript".into()),
            b"console.log('alpha')",
            10,
        )
        .unwrap();
        save_manifest(root, &mut m).unwrap();

        let all = find_across_targets(root, None, None, None, None, 10).unwrap();
        assert_eq!(all["total_targets"], 1);

        let hits = find_across_targets(root, Some("bundle"), Some("js"), None, None, 10).unwrap();
        assert_eq!(hits["count"], 1);
        assert_eq!(hits["hits"][0]["kind"], "asset");
    }

    #[test]
    fn line_range_caps_minified_line_and_manifest_validates_reserved_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("cap.test", 10).unwrap();
        let big_line = "x".repeat(20_000);
        record_asset(
            root,
            &mut m,
            "https://cap.test/min.js",
            "https://cap.test/min.js",
            "js",
            "history_js",
            "same_host",
            "proxy_history",
            false,
            None,
            None,
            None,
            None,
            Some(200),
            Some("application/javascript".into()),
            big_line.as_bytes(),
            10,
        )
        .unwrap();
        save_manifest(root, &mut m).unwrap();

        let slice = read_asset_slice(root, &m, Some(1), None, 0, 16_384, Some(1), Some(5)).unwrap();
        assert_eq!(slice["returned_bytes"], 16_384);
        assert_eq!(slice["truncated"], true);
        assert_eq!(slice["eof"], false);

        assert!(index_manifest(&m, "bogus_kind", None, None, None, None, None, 0, 10).is_err());

        // Corrupt reserved byte in KWM1 header -> rejected.
        let mp = manifest_path(root, "cap.test");
        let mut framed = fs::read(&mp).unwrap();
        framed[6] = 1;
        fs::write(&mp, framed).unwrap();
        assert_eq!(load_manifest(root, "cap.test").unwrap_err(), "Corrupt web manifest");
    }

    #[test]
    fn strict_decode_dechunks_and_rejects_unsupported_encoding() {
        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nvar a\r\n4\r\n=1;\n\r\n0\r\n\r\n";
        let (ct, body) = decoded_http_body_strict(chunked).unwrap();
        assert_eq!(ct.as_deref(), Some("application/javascript"));
        assert_eq!(body, b"var a=1;\n");

        let bad_enc = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Encoding: zstd\r\nContent-Length: 4\r\n\r\n\x28\xb5\x2f\xfd";
        let err = decoded_http_body_strict(bad_enc).unwrap_err();
        assert_eq!(err.0, "failed");
    }

    #[test]
    fn fetch_web_assets_handles_redirect_404_ct_encoding_oversize_and_no_cookies() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_clone = Arc::clone(&done);
        let seen_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_requests);

        let handle = thread::spawn(move || {
            while !done_clone.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((mut s, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen_clone.lock().unwrap().push(req.clone());
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = match path {
                    "/app.js" => {
                        let body = "const next = \"static/chunks/main.js\"; console.log('ok');";
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/_next/static/chunks/main.js" => {
                        let body = "console.log('nested');";
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/redir.js" => {
                        "HTTP/1.1 302 Found\r\nLocation: /app.js\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    }
                    "/missing.js" => {
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n404".to_owned()
                    }
                    "/not-js.txt" => {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_owned()
                    }
                    "/zstd.js" => {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Encoding: zstd\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab".to_owned()
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                };
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base = format!("http://127.0.0.1:{port}");
        let res = fetch_web_assets_blocking(
            root,
            FetchAssetsParams {
                target: "127.0.0.1".into(),
                include_cdn: false,
                cdn_host: None,
                include_source_maps: false,
                follow_nested: true,
                max_depth: 1,
                max_assets: 10,
                dry_run: false,
                explicit_urls: vec![
                    format!("{base}/redir.js"),
                    format!("{base}/missing.js"),
                    format!("{base}/not-js.txt"),
                    format!("{base}/zstd.js"),
                ],
            },
        )
        .unwrap();

        done.store(true, std::sync::atomic::Ordering::Relaxed);
        handle.join().unwrap();

        assert_eq!(res["fetched"], 2, "expected redir.js + nested main.js: {res}");
        assert_eq!(res["skipped_content_type"], 1, "{res}");
        assert_eq!(res["failed"], 2, "expected 404 + zstd unsupported: {res}");

        let logged = seen_requests.lock().unwrap();
        for req in logged.iter() {
            let lower = req.to_ascii_lowercase();
            assert!(!lower.contains("cookie:"), "Cookie header must never be sent: {req}");
            assert!(!lower.contains("authorization:"), "Authorization must never be sent: {req}");
        }
    }

    #[test]
    fn asset_strict_replace_single_entry_per_url_and_hash_dedup_for_js() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("ver.test", 10).unwrap();
        let url = "https://ver.test/app.js";
        let record = |m: &mut WebManifest, u: &str, kind: &str, body: &[u8], ts: u64| {
            record_asset(root, m, u, u, kind, "script_src", "same_host", "http_fetch", false, None, None, None, None, Some(200), Some("application/javascript".into()), body, ts).unwrap()
        };

        let (id_a, changed, _) = record(&mut m, url, "js", b"const v = 'A';", 10);
        assert_eq!(id_a, Some(1));
        assert!(changed);

        let (dup_id, dup_changed, _) = record(&mut m, url, "js", b"const v = 'A';", 11);
        assert_eq!(dup_id, id_a, "same URL + same content must be skipped");
        assert!(!dup_changed);

        let (id_b, changed_b, _) = record(&mut m, url, "js", b"const v = 'B';", 20);
        assert_eq!(id_b, id_a, "same URL + changed content must replace in place");
        assert!(changed_b);

        let (id_a2, changed_a2, _) = record(&mut m, url, "js", b"const v = 'A';", 30);
        assert_eq!(id_a2, id_a, "A -> B -> A rollback must end on the single entry");
        assert!(changed_a2);
        assert_eq!(m.assets.len(), 1, "strict replace keeps only the latest version per URL");

        let (mirror_id, mirror_changed, _) = record(&mut m, "https://ver.test/vendor.js", "js", b"const v = 'A';", 40);
        assert_eq!(mirror_id, id_a, "identical JS content on another URL must dedup to the existing asset");
        assert!(!mirror_changed);
        assert_eq!(m.assets.len(), 1);

        let (sm_id, sm_changed, _) = record(&mut m, "https://ver.test/app.js.map", "source_map", b"const v = 'A';", 50);
        assert!(sm_changed, "source_map kind must not be swallowed by the JS hash dedup");
        assert_ne!(sm_id, id_a);
        assert_eq!(m.assets.len(), 2);

        let (_, unique_blobs) = m.logical_referenced_bytes();
        assert_eq!(unique_blobs, 1, "quota counts referenced blobs only; the superseded blob stays on disk as an orphan");

        save_manifest(root, &mut m).unwrap();
        let vers = super::super::web_index::versions_report(root, "ver.test", url).unwrap();
        assert_eq!(vers["count"], 1, "no version history is retained under strict replace");
        assert_eq!(vers["versions"][0]["state"], "current");
        assert_eq!(vers["versions"][0]["content_hash"], sha256_hex(b"const v = 'A';"));
    }

    #[test]
    fn save_manifest_propagates_sqlite_sync_failure() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        ensure_web_root(root).unwrap();
        // Place a directory where the target's index db belongs so SQLite open fails.
        fs::create_dir_all(root.join("index").join("fail.test.db")).unwrap();
        let mut m = WebManifest::new("fail.test", 10).unwrap();
        let err = save_manifest(root, &mut m).unwrap_err();
        assert!(err.contains("sqlite index sync failed"), "{err}");
    }

    #[test]
    fn concurrent_stale_snapshot_save_is_rejected_without_lost_update() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut initial = WebManifest::new("race.test", 10).unwrap();
        save_manifest(root, &mut initial).unwrap();
        assert_eq!(initial.revision, 1);

        let mut writer_a = load_manifest(root, "race.test").unwrap();
        let mut writer_b = load_manifest(root, "race.test").unwrap();

        let req = b"GET /a HTTP/1.1\r\nHost: race.test\r\n\r\n";
        record_exchange(
            root,
            &mut writer_a,
            "proxy_history",
            "history:1",
            "GET",
            "https://race.test/a",
            Some(200),
            req,
            None,
            11,
        )
        .unwrap();
        save_manifest(root, &mut writer_a).unwrap();
        assert_eq!(writer_a.revision, 2);

        record_exchange(
            root,
            &mut writer_b,
            "proxy_history",
            "history:2",
            "GET",
            "https://race.test/b",
            Some(200),
            req,
            None,
            12,
        )
        .unwrap();
        let conflict = save_manifest(root, &mut writer_b).unwrap_err();
        assert!(conflict.contains("stale revision"), "{conflict}");
        assert_eq!(writer_b.revision, 1, "rejected write must not bump revision");

        let persisted = load_manifest(root, "race.test").unwrap();
        assert_eq!(persisted.revision, 2);
        assert_eq!(persisted.exchanges.len(), 1);
        assert_eq!(persisted.exchanges[0].url, "https://race.test/a");
    }

    #[test]
    fn cdn_host_filters_refs_and_normalizes_url() {
        assert_eq!(
            normalize_cdn_host("https://CDN.One.Example:443/path/app.js"),
            Some("cdn.one.example".into())
        );
        assert_eq!(normalize_cdn_host("   "), None);

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("app.test", 10).unwrap();
        upsert_ref(
            &mut m,
            "https://cdn.one.example/a.js",
            "cdn",
            "script_src",
            Some("https://app.test/".into()),
            None,
            None,
            10,
        );
        upsert_ref(
            &mut m,
            "https://cdn.two.example/b.js",
            "cdn",
            "script_src",
            Some("https://app.test/".into()),
            None,
            None,
            10,
        );
        save_manifest(root, &mut m).unwrap();

        let res = fetch_web_assets_blocking(
            root,
            FetchAssetsParams {
                target: "app.test".into(),
                include_cdn: false,
                cdn_host: Some("https://cdn.one.example/".into()),
                include_source_maps: false,
                follow_nested: false,
                max_depth: 1,
                max_assets: 10,
                dry_run: true,
                explicit_urls: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(res["cdn_host"], "cdn.one.example");
        assert_eq!(res["planned"], 1);
        assert_eq!(res["plan"][0]["url"], "https://cdn.one.example/a.js");
    }

    #[test]
    fn explicit_urls_fetch_does_not_requeue_preexisting_manifest_refs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut m = WebManifest::new("app.test", 10).unwrap();
        upsert_ref(
            &mut m,
            "https://app.test/old-failed.js",
            "same_host",
            "script_src",
            Some("https://app.test/".into()),
            None,
            None,
            10,
        );
        m.refs[0].status = "failed".into();
        upsert_ref(
            &mut m,
            "https://app.test/old-pending.js",
            "same_host",
            "script_src",
            Some("https://app.test/".into()),
            None,
            None,
            10,
        );
        save_manifest(root, &mut m).unwrap();

        let res = fetch_web_assets_blocking(
            root,
            FetchAssetsParams {
                target: "app.test".into(),
                include_cdn: false,
                cdn_host: None,
                include_source_maps: false,
                follow_nested: false,
                max_depth: 1,
                max_assets: 10,
                dry_run: true,
                explicit_urls: vec!["https://app.test/bootloader-chunk.js".into()],
            },
        )
        .unwrap();
        assert_eq!(res["planned"], 1, "{res}");
        assert_eq!(
            res["plan"][0]["url"],
            "https://app.test/bootloader-chunk.js"
        );
        assert_eq!(res["remaining_pending"], 1, "{res}");
    }

    #[test]
    fn sync_history_batch_and_extract_js_batch_parallel_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut batch = Vec::new();
        for i in 1..=12usize {
            let url = if i == 12 {
                "https://other.test/skip".to_owned()
            } else {
                format!("https://batch.test/page/{i}")
            };
            let req = format!("GET /page/{i} HTTP/1.1\r\nHost: batch.test\r\n\r\n").into_bytes();
            let html = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><script src=\"/js/c{i}.js\"></script><script>function fn{i}() {{ return '/api/v1/{i}'; }}</script></html>"
            );
            batch.push(HistoryBatchEntry {
                hist_id: i,
                method: "GET".into(),
                url,
                req_bytes: req,
                resp_bytes: Some(html.into_bytes()),
            });
        }

        let res = sync_history_batch(root, "batch.test", batch.clone(), true, false, 100).unwrap();
        assert_eq!(res["scanned"], 12);
        assert_eq!(res["captured_exchanges"], 11);
        assert_eq!(res["skipped_other_host"], 1);
        assert_eq!(res["assets_created"], 11);
        assert_eq!(res["refs_pending"], 11);
        assert_eq!(res["history_watermark"], 12);

        // Idempotent re-run skips all existing exchanges.
        let res2 = sync_history_batch(root, "batch.test", batch, true, false, 101).unwrap();
        assert_eq!(res2["captured_exchanges"], 0);
        assert_eq!(res2["skipped_existing"], 11);

        // Force parallel extract_js_batch succeeds without duplicating assets.
        let ext = extract_js_batch(root, "batch.test", true, 102).unwrap();
        assert_eq!(ext["assets_created"], 0);
        assert_eq!(ext["refs_pending"], 11);
    }

    #[test]
    fn fetch_web_assets_parallel_wave_handles_many_assets_and_gzip() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_clone = Arc::clone(&done);
        let saw_gzip_accept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_gzip_clone = Arc::clone(&saw_gzip_accept);
        let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_paths);

        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !done_clone.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((mut s, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let saw_gzip = Arc::clone(&saw_gzip_clone);
                let seen = Arc::clone(&seen_clone);
                workers.push(thread::spawn(move || {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if req.to_ascii_lowercase().contains("accept-encoding: gzip") {
                        saw_gzip.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    seen.lock().unwrap().push(path.clone());
                    let js = format!("function chunkFn() {{ return '{path}'; }}");
                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(js.as_bytes()).unwrap();
                    let gz = enc.finish().unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(&gz);
                    let _ = s.flush();
                }));
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let urls: Vec<String> = (1..=10)
            .map(|i| format!("http://127.0.0.1:{port}/chunk-{i}.js"))
            .collect();
        let res = fetch_web_assets_blocking(
            root,
            FetchAssetsParams {
                target: "127.0.0.1".into(),
                include_cdn: false,
                cdn_host: None,
                include_source_maps: false,
                follow_nested: false,
                max_depth: 1,
                max_assets: 0,
                dry_run: false,
                explicit_urls: urls,
            },
        )
        .unwrap();

        done.store(true, std::sync::atomic::Ordering::Relaxed);
        handle.join().unwrap();

        assert_eq!(res["fetched"], 10, "{res}");
        assert_eq!(res["failed"], 0, "{res}");
        assert!(saw_gzip_accept.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(seen_paths.lock().unwrap().len(), 10);
    }
}
