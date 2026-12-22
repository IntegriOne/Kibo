//! Per-target LZ4-compressed persistent memory (`<safe_host>.kmem.lz4`).
//!
//! Stores recon facts, tech stack, auth notes, endpoint × `BugClass` test matrix
//! (tested / refuted / vuln / not_tested), and auto-refinement lessons per target
//! host so agents can search which target memory to read and update cleanly.

use super::bug_matrix::{BugClass, MatrixSummary, TargetTestMatrix, TestStatus};
use super::facts::KiboProvenance;
use super::target_graph::{TargetGraph, UpsertStatus};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

/// Current schema version for `.kmem.lz4` target memory documents.
/// Version 1/0 files (without `schema_version` / `graph`) deserialize cleanly via `#[serde(default)]`.
pub const TARGET_MEMORY_SCHEMA_VERSION: u32 = 2;

/// Default per-part uncompressed ceiling for `.kmem.lz4` target memory files (16 MiB).
/// When serialized JSON exceeds this size, it is transparently split across
/// `<safe_host>.part0001.kmem.lz4`, `<safe_host>.part0002.kmem.lz4`, ... with a
/// manifest at `<safe_host>.kmem.lz4`.
pub const MAX_TARGET_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const FILE_EXT: &str = ".kmem.lz4";
const MANIFEST_MAGIC: &[u8; 8] = b"KMEMPART";
const MAX_PARTS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PartManifest {
    target: String,
    parts: usize,
    total_raw_bytes: usize,
    facts_count: usize,
    matrix_summary: MatrixSummary,
    updated_at: u64,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    part_files: Vec<String>,
    #[serde(default)]
    raw_sha256: Option<String>,
}

/// Statistics returned when persisting a single-part or multi-part target memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveMemoryStats {
    pub path: PathBuf,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub parts: usize,
}

/// Category tag for a recorded target fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetFactKind {
    Tech,
    Endpoint,
    Js,
    Auth,
    Waf,
    Refuted,
    Finding,
    Lesson,
}

impl TargetFactKind {
    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tech" | "stack" => Some(Self::Tech),
            "endpoint" | "route" => Some(Self::Endpoint),
            "js" | "javascript" => Some(Self::Js),
            "auth" | "session" => Some(Self::Auth),
            "waf" | "defense" => Some(Self::Waf),
            "refuted" | "clean" | "negative" => Some(Self::Refuted),
            "finding" | "vuln" => Some(Self::Finding),
            "lesson" | "refine" => Some(Self::Lesson),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Tech => "tech",
            Self::Endpoint => "endpoint",
            Self::Js => "js",
            Self::Auth => "auth",
            Self::Waf => "waf",
            Self::Refuted => "refuted",
            Self::Finding => "finding",
            Self::Lesson => "lesson",
        }
    }
}

/// One non-sensitive timestamped fact stored inside a target's LZ4 memory file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFact {
    pub kind: TargetFactKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub recorded_at: u64,
}

/// Validates a compact URL reference with optional `:line:column` position, e.g.
/// `https://example.com/assets/js/01.js:50:100`. Rejects full JS/HTML bodies or multiline blobs.
pub fn normalize_location(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("location cannot be empty".into());
    }
    if trimmed.len() > 2048 {
        return Err("location exceeds maximum length (2048 bytes); store only the URL:line:column reference, not full JS/page content".into());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("location must be a single URL reference without whitespace (e.g. https://example.com/assets/js/01.js:50:100)".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let has_scheme = lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("wss://")
        || lower.starts_with("ws://");
    if !has_scheme {
        return Err("location must be a full proxy URL starting with http://, https://, ws://, or wss:// (e.g. https://example.com/assets/js/01.js:50:100)".into());
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return Err("location must not contain HTML/script tags; store only URL:line:column".into());
    }
    Ok(trimmed.to_owned())
}

/// Full per-target persistent memory document (serialized as JSON, compressed with LZ4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetMemory {
    pub schema_version: u32,
    pub target: String,
    pub tech_stack: Vec<String>,
    pub auth_notes: Vec<String>,
    pub facts: Vec<TargetFact>,
    pub refinements: Vec<String>,
    pub matrix: TargetTestMatrix,
    pub graph: TargetGraph,
    pub updated_at: u64,
}

/// Lightweight summary returned by [`list_targets`] without loading full matrix details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetMemorySummary {
    pub target: String,
    pub file_name: String,
    pub compressed_bytes: u64,
    pub parts: usize,
    pub facts_count: usize,
    pub not_tested: usize,
    pub refuted: usize,
    pub vuln: usize,
    pub updated_at: u64,
}

/// Cross-target search hit so the agent knows which `.kmem.lz4` memory file to read/update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetMemoryHit {
    pub target: String,
    pub file_name: String,
    pub section: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub snippet: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Strictly sanitizes a target host/URL into a safe lowercase filename stem
/// containing only `[a-z0-9._-]` (prevents path traversal and ADS attacks).
pub fn sanitize_target_key(target: &str) -> Result<String, String> {
    let host = super::host_of(target);
    let candidate = if host.is_empty() {
        target.trim().to_ascii_lowercase()
    } else {
        host
    };
    if candidate.is_empty() {
        return Err("target host cannot be empty".into());
    }
    let is_ipv6 = candidate.contains(':');
    let mut safe = String::with_capacity(candidate.len());
    for ch in candidate.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            safe.push(ch);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches('.').trim_matches('_');
    if trimmed.is_empty() || trimmed.contains("..") {
        return Err(format!("invalid target identifier '{target}'"));
    }
    let key = if is_ipv6 {
        format!("ipv6_{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if key.len() <= 120 {
        return Ok(key);
    }
    // Preserve prefix + SHA-256 suffix so long targets with shared prefixes never collide.
    let digest = super::journal::sha256_hex(key.as_bytes());
    let prefix: String = key.chars().take(103).collect();
    Ok(format!("{prefix}-{}", &digest[..16]))
}

pub fn target_memory_path(dir: &Path, target: &str) -> Result<PathBuf, String> {
    let key = sanitize_target_key(target)?;
    Ok(dir.join(format!("{key}{FILE_EXT}")))
}

/// Per-(directory, target_key) mutex so parallel subagents calling `save_memory`
/// serialize their load-mutate-save cycle without lost updates.
pub fn target_memory_lock(dir: &Path, target: &str) -> Result<Arc<Mutex<()>>, String> {
    static LOCKS: LazyLock<Mutex<HashMap<(PathBuf, String), Arc<Mutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = sanitize_target_key(target)?;
    let map_key = (dir.to_path_buf(), key);
    let mut map = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    Ok(Arc::clone(
        map.entry(map_key)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    ))
}

fn part_file_name(key: &str, part_index: usize) -> String {
    format!("{key}.part{part_index:04}{FILE_EXT}")
}

fn gen_part_file_name(key: &str, generation: u64, part_index: usize) -> String {
    format!("{key}.g{generation:08}.part{part_index:04}{FILE_EXT}")
}

fn is_part_file_name(file_name: &str) -> bool {
    if let Some(stem) = file_name.strip_suffix(FILE_EXT)
        && let Some((_, suffix)) = stem.rsplit_once(".part")
    {
        return suffix.len() == 4 && suffix.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn remove_files(dir: &Path, file_names: &[String]) {
    for name in file_names {
        let p = dir.join(name);
        // ignore: best-effort cleanup of superseded generation shard files
        let _ = fs::remove_file(p);
    }
}

fn write_atomic(dir: &Path, path: &Path, data: &[u8]) -> Result<(), String> {
    let mut tmp =
        tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("create temp memory file: {e}"))?;
    tmp.write_all(data)
        .map_err(|e| format!("write temp memory file: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("sync temp memory file: {e}"))?;
    tmp.persist(path)
        .map_err(|e| format!("commit target memory file: {}", e.error))?;
    Ok(())
}

fn remove_stale_parts(dir: &Path, key: &str, keep_parts: usize) {
    let prefix = format!("{key}.part");
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(rest) = name.strip_prefix(&prefix)
            && let Some(num_str) = rest.strip_suffix(FILE_EXT)
            && num_str.len() == 4
            && let Ok(num) = num_str.parse::<usize>()
            && num > keep_parts
        {
            // ignore: best-effort cleanup of superseded shard files
            let _ = fs::remove_file(path);
        }
    }
}

fn decode_lz4_bounded(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if data.len() < 4 {
        return Err("corrupt target memory file (truncated lz4 header)".into());
    }
    let declared = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if declared > max_out {
        return Err("target memory exceeds per-part decompression limit".into());
    }
    let out = lz4_flex::block::decompress_size_prepended(data)
        .map_err(|e| format!("lz4 decompress target memory: {e}"))?;
    if out.len() > max_out {
        return Err("target memory exceeds per-part decompression limit".into());
    }
    Ok(out)
}

impl TargetMemory {
    pub fn new(target: impl Into<String>) -> Result<Self, String> {
        let raw = target.into();
        let key = sanitize_target_key(&raw)?;
        Ok(Self {
            schema_version: TARGET_MEMORY_SCHEMA_VERSION,
            target: key,
            updated_at: now_unix_secs(),
            ..Self::default()
        })
    }

    /// Ensures the root `host:<target>` node exists in the target graph.
    pub fn ensure_host_node(&mut self, now_ts: u64) -> String {
        let key = self.target.clone();
        if let Ok((id, _)) = self
            .graph
            .upsert_node("host", &key, Some(&key), BTreeMap::new(), None, now_ts)
        {
            return id;
        }
        format!("host:{key}")
    }

    /// Records a fact and mirrors it into the knowledge graph as a node + edge.
    pub fn add_fact_with_provenance(
        &mut self,
        kind: TargetFactKind,
        text: impl Into<String>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> bool {
        self.add_fact_with_location_and_provenance(kind, text, None, provenance, now_ts)
    }

    /// Records a fact with an optional compact `location` (`https://host/path.js:line:col`)
    /// and mirrors it into the knowledge graph as a node + edge.
    pub fn add_fact_with_location_and_provenance(
        &mut self,
        kind: TargetFactKind,
        text: impl Into<String>,
        location: Option<String>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> bool {
        let clean = text.into().trim().to_owned();
        if clean.is_empty() {
            return false;
        }
        let added = self.add_fact(kind, clean.clone(), now_ts);
        let mut loc_updated = false;
        if let Some(ref loc) = location
            && let Some(fact) = self
                .facts
                .iter_mut()
                .find(|f| f.kind == kind && f.text.eq_ignore_ascii_case(&clean))
            && fact.location.as_deref() != Some(loc.as_str())
        {
            fact.location = Some(loc.clone());
            loc_updated = true;
        }
        let host_id = self.ensure_host_node(now_ts);
        let node_kind = match kind {
            TargetFactKind::Tech => "tech",
            TargetFactKind::Endpoint => "endpoint",
            TargetFactKind::Js => "js",
            TargetFactKind::Auth => "auth",
            TargetFactKind::Waf => "waf",
            TargetFactKind::Finding => "finding",
            TargetFactKind::Refuted | TargetFactKind::Lesson => "observation",
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("fact_kind".into(), kind.label().into());
        if let Some(ref loc) = location {
            attrs.insert("location".into(), loc.clone());
        }
        if let Ok((nid, nstatus)) =
            self.graph
                .upsert_node(node_kind, &clean, Some(&clean), attrs, provenance, now_ts)
        {
            let edge_type = match kind {
                TargetFactKind::Tech => "USES_TECH",
                TargetFactKind::Endpoint => "EXPOSES",
                TargetFactKind::Auth => "USES_AUTH",
                TargetFactKind::Finding => "HAS_FINDING",
                _ => "ABOUT",
            };
            let mut eprops = BTreeMap::new();
            if let Some(ref loc) = location {
                eprops.insert("location".into(), loc.clone());
            }
            let (_, estatus) = self
                .graph
                .upsert_edge(&host_id, &nid, edge_type, eprops, now_ts)
                .unwrap_or((String::new(), UpsertStatus::Unchanged));
            if added || loc_updated || nstatus.changed() || estatus.changed() {
                self.schema_version = TARGET_MEMORY_SCHEMA_VERSION;
                self.updated_at = now_ts;
                return true;
            }
        }
        added || loc_updated
    }

    /// Mirrors a seeded endpoint into the graph (`host EXPOSES endpoint`).
    pub fn seed_endpoint_graph(
        &mut self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> UpsertStatus {
        self.seed_endpoint_graph_with_evidence(
            method,
            path,
            content_type,
            None,
            None,
            provenance,
            now_ts,
        )
    }

    /// Mirrors a seeded endpoint into the graph (`host EXPOSES endpoint`) with optional
    /// source `location` (`URL:line:col`) and `evidence_ref` (`attack#../req#..` / `hist#..`)
    /// so Discovery Expansion findings link cleanly back to evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn seed_endpoint_graph_with_evidence(
        &mut self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        location: Option<&str>,
        evidence_ref: Option<&str>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> UpsertStatus {
        let host_id = self.ensure_host_node(now_ts);
        let m = method.trim().to_ascii_uppercase();
        let p = path.trim();
        let ep_key = format!("{m} {p}");
        let mut attrs = BTreeMap::new();
        attrs.insert("method".into(), m);
        attrs.insert("path".into(), p.to_owned());
        if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
            attrs.insert("content_type".into(), ct.to_owned());
        }
        if let Some(loc) = location.map(str::trim).filter(|s| !s.is_empty()) {
            attrs.insert("location".into(), loc.to_owned());
        }
        let Ok((ep_id, nstatus)) = self.graph.upsert_node(
            "endpoint",
            &ep_key,
            Some(&ep_key),
            attrs,
            provenance.clone(),
            now_ts,
        ) else {
            return UpsertStatus::Unchanged;
        };
        let estatus = self
            .graph
            .upsert_edge(&host_id, &ep_id, "EXPOSES", BTreeMap::new(), now_ts)
            .map(|(_, s)| s)
            .unwrap_or(UpsertStatus::Unchanged);
        let mut overall = combine_status(nstatus, estatus);
        if let Some(ev) = evidence_ref.map(str::trim).filter(|s| !s.is_empty())
            && let Ok((ev_id, sev)) = self.graph.upsert_node(
                "evidence",
                ev,
                Some(ev),
                BTreeMap::new(),
                provenance,
                now_ts,
            )
            && let Ok((_, see)) =
                self.graph
                    .upsert_edge(&ep_id, &ev_id, "EVIDENCED_BY", BTreeMap::new(), now_ts)
        {
            overall = combine_status(overall, sev);
            overall = combine_status(overall, see);
        }
        if overall.changed() {
            self.schema_version = TARGET_MEMORY_SCHEMA_VERSION;
            self.updated_at = now_ts;
        }
        overall
    }

    /// Atomic pipeline pass (analog `codebase-memory-mcp` pipeline): updates both the
    /// endpoint × BugClass matrix and the target knowledge graph (`endpoint`, `bug_class`,
    /// optional `evidence` nodes + `TESTS` / `REFUTED_BY` / `CONFIRMED_BY` / `EVIDENCED_BY`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_test(
        &mut self,
        method: &str,
        path: &str,
        bug_class: BugClass,
        status: TestStatus,
        notes: Option<String>,
        evidence_ref: Option<String>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> Result<UpsertStatus, String> {
        let m = method.trim().to_ascii_uppercase();
        let p = path.trim();
        if m.is_empty() || p.is_empty() {
            return Err("method and path cannot be empty".into());
        }
        self.set_matrix_result(
            &m,
            p,
            bug_class,
            status,
            notes.clone(),
            evidence_ref.clone(),
            now_ts,
        );
        self.schema_version = TARGET_MEMORY_SCHEMA_VERSION;
        let host_id = self.ensure_host_node(now_ts);
        let ep_key = format!("{m} {p}");
        let mut ep_attrs = BTreeMap::new();
        ep_attrs.insert("method".into(), m.clone());
        ep_attrs.insert("path".into(), p.to_owned());
        let (ep_id, s_ep) = self.graph.upsert_node(
            "endpoint",
            &ep_key,
            Some(&ep_key),
            ep_attrs,
            provenance.clone(),
            now_ts,
        )?;
        let (_, s_host) =
            self.graph
                .upsert_edge(&host_id, &ep_id, "EXPOSES", BTreeMap::new(), now_ts)?;
        let mut bc_attrs = BTreeMap::new();
        bc_attrs.insert("label".into(), bug_class.label().to_owned());
        let (bc_id, s_bc) = self.graph.upsert_node(
            "bug_class",
            bug_class.id(),
            Some(bug_class.label()),
            bc_attrs,
            provenance.clone(),
            now_ts,
        )?;

        let mut props = BTreeMap::new();
        props.insert("status".into(), status.label().to_owned());
        if let Some(ref ev) = evidence_ref
            && !ev.trim().is_empty()
        {
            props.insert("evidence_ref".into(), ev.trim().to_owned());
        }
        if let Some(ref n) = notes
            && !n.trim().is_empty()
        {
            props.insert("notes".into(), n.trim().to_owned());
        }
        if let Some(ref prov) = provenance
            && let Some(ref tool) = prov.tool
        {
            props.insert("via".into(), tool.clone());
        }

        let (_, s_tests) =
            self.graph
                .upsert_edge(&ep_id, &bc_id, "TESTS", props.clone(), now_ts)?;
        let mut overall = combine_status(s_ep, s_host);
        overall = combine_status(overall, s_bc);
        overall = combine_status(overall, s_tests);

        match status {
            TestStatus::Refuted => {
                let (_, s) =
                    self.graph
                        .upsert_edge(&ep_id, &bc_id, "REFUTED_BY", props.clone(), now_ts)?;
                overall = combine_status(overall, s);
            }
            TestStatus::Vuln => {
                let (_, s) =
                    self.graph
                        .upsert_edge(&ep_id, &bc_id, "CONFIRMED_BY", props.clone(), now_ts)?;
                overall = combine_status(overall, s);
                let finding_key = format!("{m} {p} [{}]", bug_class.id());
                let (fid, sf) = self.graph.upsert_node(
                    "finding",
                    &finding_key,
                    Some(&finding_key),
                    props.clone(),
                    provenance.clone(),
                    now_ts,
                )?;
                let (_, se) =
                    self.graph
                        .upsert_edge(&ep_id, &fid, "HAS_FINDING", BTreeMap::new(), now_ts)?;
                overall = combine_status(overall, sf);
                overall = combine_status(overall, se);
                if let Some(ref ev) = evidence_ref
                    && !ev.trim().is_empty()
                {
                    let (ev_id, sev) = self.graph.upsert_node(
                        "evidence",
                        ev.trim(),
                        Some(ev.trim()),
                        BTreeMap::new(),
                        provenance,
                        now_ts,
                    )?;
                    let (_, sfe) = self.graph.upsert_edge(
                        &fid,
                        &ev_id,
                        "EVIDENCED_BY",
                        BTreeMap::new(),
                        now_ts,
                    )?;
                    overall = combine_status(overall, sev);
                    overall = combine_status(overall, sfe);
                }
                return Ok(overall);
            }
            _ => {}
        }

        if let Some(ref ev) = evidence_ref
            && !ev.trim().is_empty()
        {
            let (ev_id, sev) = self.graph.upsert_node(
                "evidence",
                ev.trim(),
                Some(ev.trim()),
                BTreeMap::new(),
                provenance,
                now_ts,
            )?;
            let (_, see) = self.graph.upsert_edge(
                &ep_id,
                &ev_id,
                "EVIDENCED_BY",
                BTreeMap::new(),
                now_ts,
            )?;
            overall = combine_status(overall, sev);
            overall = combine_status(overall, see);
        }
        Ok(overall)
    }

    pub fn add_fact(&mut self, kind: TargetFactKind, text: impl Into<String>, now_ts: u64) -> bool {
        let clean = text.into().trim().to_owned();
        if clean.is_empty() {
            return false;
        }
        if kind == TargetFactKind::Tech
            && !self
                .tech_stack
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&clean))
        {
            self.tech_stack.push(clean.clone());
        }
        if kind == TargetFactKind::Auth
            && !self
                .auth_notes
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&clean))
        {
            self.auth_notes.push(clean.clone());
        }
        if kind == TargetFactKind::Lesson
            && !self
                .refinements
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&clean))
        {
            self.refinements.push(clean.clone());
        }
        if self
            .facts
            .iter()
            .any(|f| f.kind == kind && f.text.eq_ignore_ascii_case(&clean))
        {
            return false;
        }
        self.facts.push(TargetFact {
            kind,
            text: clean,
            location: None,
            recorded_at: now_ts,
        });
        self.updated_at = now_ts;
        true
    }

    pub fn set_matrix_result(
        &mut self,
        method: &str,
        path: &str,
        bug_class: BugClass,
        status: TestStatus,
        notes: Option<String>,
        evidence_ref: Option<String>,
        now_ts: u64,
    ) {
        self.matrix
            .set_status(method, path, bug_class, status, notes, evidence_ref, now_ts);
        self.updated_at = now_ts;
    }

    /// Inserts many facts in O(n) by pre-indexing existing `(kind, lowercase text)`.
    pub fn add_facts_batch(
        &mut self,
        kind: TargetFactKind,
        items: impl IntoIterator<Item = String>,
        now_ts: u64,
    ) -> usize {
        use std::collections::HashSet;
        let mut seen: HashSet<String> = self
            .facts
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| f.text.to_ascii_lowercase())
            .collect();
        let mut added = 0usize;
        for raw in items {
            let clean = raw.trim().to_owned();
            if clean.is_empty() {
                continue;
            }
            if !seen.insert(clean.to_ascii_lowercase()) {
                continue;
            }
            self.facts.push(TargetFact {
                kind,
                text: clean,
                location: None,
                recorded_at: now_ts,
            });
            added += 1;
        }
        if added > 0 {
            self.updated_at = now_ts;
        }
        added
    }

    /// Compact bounded summary formatted for agent prompt injection.
    pub fn to_compact_prompt(&self, max_items: usize) -> String {
        use std::fmt::Write as _;
        let s = self.matrix.summary();
        let mut out = format!(
            "Target memory `{}`: {} facts, matrix total={} (not_tested={}, testing={}, refuted={}, vuln={})\n",
            self.target,
            self.facts.len(),
            s.total,
            s.not_tested,
            s.testing,
            s.refuted,
            s.vuln
        );
        let graph_summary = self.graph.compact_summary(max_items.min(5));
        if !graph_summary.is_empty() {
            out.push_str(&graph_summary);
        }
        if !self.tech_stack.is_empty() {
            let _ = writeln!(out, "  tech: {}", self.tech_stack.join(", "));
        }
        for fact in self.facts.iter().rev().take(max_items) {
            if let Some(ref loc) = fact.location {
                let _ = writeln!(out, "  [{}] {} @ {}", fact.kind.label(), fact.text, loc);
            } else {
                let _ = writeln!(out, "  [{}] {}", fact.kind.label(), fact.text);
            }
        }
        let next = self.matrix.next_candidates(max_items.min(5));
        if !next.is_empty() {
            out.push_str("  next untested:\n");
            for item in next {
                let _ = writeln!(
                    out,
                    "    - {} {} -> {} ({})",
                    item.method,
                    item.path,
                    item.bug_class.id(),
                    item.bug_class.descriptor().recommended_tool
                );
            }
        }
        out
    }
}

/// Encodes `memory` as JSON and compresses it with `lz4_flex`.
pub fn encode_lz4(memory: &TargetMemory) -> Result<(Vec<u8>, usize), String> {
    let json = serde_json::to_vec(memory).map_err(|e| format!("serialize target memory: {e}"))?;
    if json.len() > MAX_TARGET_MEMORY_BYTES {
        return Err("target memory exceeds 16 MiB uncompressed limit".into());
    }
    let compressed = lz4_flex::block::compress_prepend_size(&json);
    Ok((compressed, json.len()))
}

/// Decompresses bounded LZ4 bytes and deserializes [`TargetMemory`].
pub fn decode_lz4(data: &[u8]) -> Result<TargetMemory, String> {
    let json = decode_lz4_bounded(data, MAX_TARGET_MEMORY_BYTES)?;
    serde_json::from_slice(&json).map_err(|e| format!("deserialize target memory: {e}"))
}

fn decode_manifest(data: &[u8]) -> Result<Option<PartManifest>, String> {
    let Some(body) = data.strip_prefix(MANIFEST_MAGIC) else {
        return Ok(None);
    };
    let json = decode_lz4_bounded(body, 256 * 1024)?;
    let manifest: PartManifest =
        serde_json::from_slice(&json).map_err(|e| format!("deserialize memory manifest: {e}"))?;
    if manifest.parts == 0 || manifest.parts > MAX_PARTS {
        return Err("invalid target memory part count".into());
    }
    Ok(Some(manifest))
}

fn load_from_path(dir: &Path, path: &Path) -> Result<TargetMemory, String> {
    let bytes = fs::read(path).map_err(|e| format!("read target memory file: {e}"))?;
    let Some(manifest) = decode_manifest(&bytes)? else {
        return decode_lz4(&bytes);
    };
    let budget = usize::try_from(crate::proxy::memory_guard::ram_budget_bytes()).unwrap_or(usize::MAX);
    let max_total = budget.clamp(
        MAX_TARGET_MEMORY_BYTES,
        MAX_PARTS.saturating_mul(MAX_TARGET_MEMORY_BYTES),
    );
    if manifest.total_raw_bytes > max_total {
        return Err("target memory exceeds host RAM safety budget".into());
    }
    let key = sanitize_target_key(&manifest.target)?;
    let mut joined = Vec::with_capacity(manifest.total_raw_bytes.min(64 * 1024 * 1024));
    for idx in 1..=manifest.parts {
        let pname = manifest
            .part_files
            .get(idx - 1)
            .cloned()
            .unwrap_or_else(|| part_file_name(&key, idx));
        let part_path = dir.join(&pname);
        let part_bytes =
            fs::read(&part_path).map_err(|e| format!("read target memory part {idx}: {e}"))?;
        let chunk = decode_lz4_bounded(&part_bytes, MAX_TARGET_MEMORY_BYTES)?;
        if joined.len().saturating_add(chunk.len()) > max_total
            || joined.len().saturating_add(chunk.len()) > manifest.total_raw_bytes
        {
            return Err("multi-part target memory exceeds declared manifest size".into());
        }
        joined.extend_from_slice(&chunk);
    }
    if joined.len() != manifest.total_raw_bytes {
        return Err("multi-part target memory size mismatch".into());
    }
    if let Some(ref expected) = manifest.raw_sha256
        && &super::journal::sha256_hex(&joined) != expected
    {
        return Err("multi-part target memory sha256 mismatch".into());
    }
    serde_json::from_slice(&joined).map_err(|e| format!("deserialize multi-part target memory: {e}"))
}

fn previous_manifest_info(path: &Path) -> (u64, Vec<String>) {
    let Ok(bytes) = fs::read(path) else {
        return (0, Vec::new());
    };
    let Ok(Some(prev)) = decode_manifest(&bytes) else {
        return (0, Vec::new());
    };
    let files = if !prev.part_files.is_empty() {
        prev.part_files
    } else if let Ok(key) = sanitize_target_key(&prev.target) {
        (1..=prev.parts).map(|i| part_file_name(&key, i)).collect()
    } else {
        Vec::new()
    };
    (prev.generation, files)
}

/// Atomically persists `memory` as `<dir>/<safe_host>.kmem.lz4`, splitting into
/// generation-isolated shard files (`<key>.g<gen>.part0001.kmem.lz4`) when uncompressed
/// JSON exceeds `max_part_bytes`. Old generation parts are deleted ONLY after the new
/// manifest commits atomically, so an interrupted save never mixes two revisions.
pub fn save_target_sharded(
    dir: &Path,
    memory: &TargetMemory,
    max_part_bytes: usize,
) -> Result<SaveMemoryStats, String> {
    fs::create_dir_all(dir).map_err(|e| format!("create target memory dir: {e}"))?;
    let key = sanitize_target_key(&memory.target)?;
    let path = dir.join(format!("{key}{FILE_EXT}"));
    let (prev_gen, prev_files) = previous_manifest_info(&path);
    let json = serde_json::to_vec(memory).map_err(|e| format!("serialize target memory: {e}"))?;
    let limit = max_part_bytes.clamp(128, MAX_TARGET_MEMORY_BYTES);
    let raw_bytes = json.len();

    if raw_bytes <= limit {
        let compressed = lz4_flex::block::compress_prepend_size(&json);
        let compressed_bytes = compressed.len();
        write_atomic(dir, &path, &compressed)?;
        remove_files(dir, &prev_files);
        remove_stale_parts(dir, &key, 0);
        return Ok(SaveMemoryStats {
            path,
            raw_bytes,
            compressed_bytes,
            parts: 1,
        });
    }

    let chunks: Vec<&[u8]> = json.chunks(limit).collect();
    if chunks.len() > MAX_PARTS {
        return Err(format!(
            "target memory exceeds maximum shard count ({MAX_PARTS} parts)"
        ));
    }
    let next_gen = prev_gen.saturating_add(1);
    let mut part_files = Vec::with_capacity(chunks.len());
    let mut total_compressed = 0usize;
    for (i, chunk) in chunks.iter().enumerate() {
        let pname = gen_part_file_name(&key, next_gen, i + 1);
        let part_path = dir.join(&pname);
        let compressed = lz4_flex::block::compress_prepend_size(chunk);
        total_compressed = total_compressed.saturating_add(compressed.len());
        write_atomic(dir, &part_path, &compressed)?;
        part_files.push(pname);
    }
    let manifest = PartManifest {
        target: key.clone(),
        parts: chunks.len(),
        total_raw_bytes: raw_bytes,
        facts_count: memory.facts.len(),
        matrix_summary: memory.matrix.summary(),
        updated_at: memory.updated_at,
        generation: next_gen,
        part_files,
        raw_sha256: Some(super::journal::sha256_hex(&json)),
    };
    let manifest_json =
        serde_json::to_vec(&manifest).map_err(|e| format!("serialize memory manifest: {e}"))?;
    let compressed_manifest = lz4_flex::block::compress_prepend_size(&manifest_json);
    let mut envelope = Vec::with_capacity(MANIFEST_MAGIC.len() + compressed_manifest.len());
    envelope.extend_from_slice(MANIFEST_MAGIC);
    envelope.extend_from_slice(&compressed_manifest);
    total_compressed = total_compressed.saturating_add(envelope.len());
    write_atomic(dir, &path, &envelope)?;
    // Delete previous generation parts ONLY after the new manifest pointer committed.
    remove_files(dir, &prev_files);
    Ok(SaveMemoryStats {
        path,
        raw_bytes,
        compressed_bytes: total_compressed,
        parts: chunks.len(),
    })
}

/// Atomically persists `memory` using the default 16 MiB per-part limit.
pub fn save_target(dir: &Path, memory: &TargetMemory) -> Result<(PathBuf, usize, usize), String> {
    let stats = save_target_sharded(dir, memory, MAX_TARGET_MEMORY_BYTES)?;
    Ok((stats.path, stats.raw_bytes, stats.compressed_bytes))
}

/// Loads an existing target's single-part or multi-part LZ4 memory, or creates an empty one.
pub fn load_or_create_target(dir: &Path, target: &str) -> Result<TargetMemory, String> {
    let path = target_memory_path(dir, target)?;
    if !path
        .try_exists()
        .map_err(|e| format!("check target memory path: {e}"))?
    {
        return TargetMemory::new(target);
    }
    load_from_path(dir, &path)
}

/// Lists all stored `.kmem.lz4` target memory files under `dir` (one row per target,
/// transparently aggregating multi-part shard sizes).
pub fn list_targets(dir: &Path) -> Result<Vec<TargetMemorySummary>, String> {
    if !dir
        .try_exists()
        .map_err(|e| format!("check target memory dir: {e}"))?
    {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read target memory dir: {e}"))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file_name.ends_with(FILE_EXT) || is_part_file_name(file_name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if let Ok(Some(manifest)) = decode_manifest(&bytes) {
            let mut total_size = meta.len();
            if let Ok(key) = sanitize_target_key(&manifest.target) {
                for idx in 1..=manifest.parts {
                    if let Ok(pmeta) = fs::metadata(dir.join(part_file_name(&key, idx))) {
                        total_size = total_size.saturating_add(pmeta.len());
                    }
                }
            }
            let s = manifest.matrix_summary;
            out.push(TargetMemorySummary {
                target: manifest.target,
                file_name: file_name.to_owned(),
                compressed_bytes: total_size,
                parts: manifest.parts,
                facts_count: manifest.facts_count,
                not_tested: s.not_tested,
                refuted: s.refuted,
                vuln: s.vuln,
                updated_at: manifest.updated_at,
            });
            continue;
        }
        let Ok(mem) = decode_lz4(&bytes) else {
            continue;
        };
        let s = mem.matrix.summary();
        out.push(TargetMemorySummary {
            target: mem.target,
            file_name: file_name.to_owned(),
            compressed_bytes: meta.len(),
            parts: 1,
            facts_count: mem.facts.len(),
            not_tested: s.not_tested,
            refuted: s.refuted,
            vuln: s.vuln,
            updated_at: mem.updated_at,
        });
    }
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(out)
}

/// Searches across all stored `.kmem.lz4` target memory files (single- and multi-part)
/// so agents can quickly identify which target memory matches a query and needs updating.
pub fn search_all(dir: &Path, query: &str, limit: usize) -> Result<Vec<TargetMemoryHit>, String> {
    search_all_filtered(dir, query, None, None, limit)
}

/// Searches across all stored `.kmem.lz4` target memory files, including embedded
/// `graph.nodes` and `graph.edges`. When `kind` or `edge_type` is provided, only
/// matching graph entries are returned (even when `query` is empty).
pub fn search_all_filtered(
    dir: &Path,
    query: &str,
    kind: Option<&str>,
    edge_type: Option<&str>,
    limit: usize,
) -> Result<Vec<TargetMemoryHit>, String> {
    use super::target_graph::GraphSearchQuery;

    if !dir
        .try_exists()
        .map_err(|e| format!("check target memory dir: {e}"))?
    {
        return Ok(Vec::new());
    }
    let q = query.trim().to_ascii_lowercase();
    let kind_clean = kind.map(str::trim).filter(|s| !s.is_empty());
    let edge_clean = edge_type.map(str::trim).filter(|s| !s.is_empty());
    let graph_only = kind_clean.is_some() || edge_clean.is_some();
    let mut hits = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read target memory dir: {e}"))? {
        if hits.len() >= limit {
            break;
        }
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file_name.ends_with(FILE_EXT) || is_part_file_name(file_name) {
            continue;
        }
        let Ok(mem) = load_from_path(dir, &path) else {
            continue;
        };
        if !graph_only {
            if q.is_empty() || mem.target.to_ascii_lowercase().contains(&q) {
                hits.push(TargetMemoryHit {
                    target: mem.target.clone(),
                    file_name: file_name.to_owned(),
                    section: "target".into(),
                    id: None,
                    snippet: format!(
                        "{} facts, {} matrix entries, {} nodes, {} edges",
                        mem.facts.len(),
                        mem.matrix.len(),
                        mem.graph.node_count(),
                        mem.graph.edge_count()
                    ),
                });
                continue;
            }
            for fact in &mem.facts {
                if hits.len() >= limit {
                    break;
                }
                let loc_match = fact
                    .location
                    .as_deref()
                    .is_some_and(|l| l.to_ascii_lowercase().contains(&q));
                if fact.text.to_ascii_lowercase().contains(&q)
                    || fact.kind.label().contains(&q)
                    || loc_match
                {
                    let snippet = match fact.location {
                        Some(ref loc) => format!("{} @ {loc}", fact.text),
                        None => fact.text.clone(),
                    };
                    hits.push(TargetMemoryHit {
                        target: mem.target.clone(),
                        file_name: file_name.to_owned(),
                        section: fact.kind.label().into(),
                        id: None,
                        snippet,
                    });
                }
            }
            for item in mem.matrix.search(&q, limit.saturating_sub(hits.len())) {
                if hits.len() >= limit {
                    break;
                }
                hits.push(TargetMemoryHit {
                    target: mem.target.clone(),
                    file_name: file_name.to_owned(),
                    section: "matrix".into(),
                    id: None,
                    snippet: format!(
                        "{} {} [{}] => {} ({})",
                        item.method,
                        item.path,
                        item.bug_class.id(),
                        item.status.label(),
                        item.notes
                    ),
                });
            }
        }
        let remaining = limit.saturating_sub(hits.len());
        if remaining == 0 {
            continue;
        }
        let graph_hits = mem.graph.search(
            &GraphSearchQuery {
                query: &q,
                kind: kind_clean,
                edge_type: edge_clean,
            },
            remaining,
        );
        for node in graph_hits.nodes {
            if hits.len() >= limit {
                break;
            }
            let loc = node.attrs.get("location").map(String::as_str);
            let snippet = match loc {
                Some(l) => format!("{} ({}) @ {l}", node.name, node.id),
                None => format!("{} ({})", node.name, node.id),
            };
            hits.push(TargetMemoryHit {
                target: mem.target.clone(),
                file_name: file_name.to_owned(),
                section: "graph_node".into(),
                id: Some(node.id),
                snippet,
            });
        }
        for edge in graph_hits.edges {
            if hits.len() >= limit {
                break;
            }
            let loc = edge.props.get("location").map(String::as_str);
            let snippet = match loc {
                Some(l) => format!("{} -[{}]-> {} @ {l}", edge.from, edge.edge_type, edge.to),
                None => format!("{} -[{}]-> {}", edge.from, edge.edge_type, edge.to),
            };
            hits.push(TargetMemoryHit {
                target: mem.target.clone(),
                file_name: file_name.to_owned(),
                section: "graph_edge".into(),
                id: Some(format!("{}|{}|{}", edge.from, edge.edge_type, edge.to)),
                snippet,
            });
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_key_sanitizes_urls_and_blocks_traversal() {
        assert_eq!(sanitize_target_key("https://App.Example.com:8443/api").unwrap(), "app.example.com");
        assert_eq!(sanitize_target_key("https://App.Example.com./api").unwrap(), "app.example.com");
        assert_eq!(sanitize_target_key("http://[::1]:8080/api").unwrap(), "ipv6_1");
        assert_eq!(sanitize_target_key("[2001:db8::1]").unwrap(), "ipv6_2001_db8__1");
        assert_ne!(
            sanitize_target_key("https://api.example.com").unwrap(),
            sanitize_target_key("https://app.example.com").unwrap()
        );
        assert_ne!(
            sanitize_target_key("https://www.example.com").unwrap(),
            sanitize_target_key("https://example.com").unwrap()
        );
        assert!(sanitize_target_key("   ").is_err());
        assert!(sanitize_target_key("../../../etc/passwd").is_err());
    }

    #[test]
    fn lz4_round_trip_save_list_and_cross_target_search_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut mem = TargetMemory::new("https://shop.example.com").unwrap();
        mem.add_fact(TargetFactKind::Tech, "Next.js + Node.js + PostgreSQL", 10);
        mem.add_fact(TargetFactKind::Lesson, "Checkout validates price server-side", 20);
        mem.matrix.seed_endpoint("POST", "/api/checkout", "", Some("application/json"), 15);
        mem.set_matrix_result(
            "POST",
            "/api/checkout",
            BugClass::PriceManipulation,
            TestStatus::Refuted,
            Some("Verified server recalculates subtotal".into()),
            Some("hist#42".into()),
            25,
        );
        let (path, raw_len, comp_len) = save_target(dir.path(), &mem).unwrap();
        assert!(path.to_string_lossy().ends_with("shop.example.com.kmem.lz4"));
        assert!(comp_len < raw_len, "lz4 should compress repetitive matrix JSON");

        let loaded = load_or_create_target(dir.path(), "shop.example.com").unwrap();
        assert_eq!(loaded.tech_stack, ["Next.js + Node.js + PostgreSQL"]);
        assert_eq!(loaded.matrix.summary().refuted, 1);

        let listed = list_targets(dir.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].target, "shop.example.com");

        let hits = search_all(dir.path(), "subtotal", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target, "shop.example.com");
        assert_eq!(hits[0].section, "matrix");

        assert!(loaded.to_compact_prompt(5).contains("next untested:"));
    }

    #[test]
    fn lz4_decoder_rejects_oversized_declared_length() {
        let bogus = (MAX_TARGET_MEMORY_BYTES as u32 + 1).to_le_bytes();
        assert!(decode_lz4(&bogus).is_err());
    }

    #[test]
    fn multi_part_lz4_splits_reassembles_lists_once_searches_and_cleans_stale_parts() {
        let dir = tempfile::tempdir().unwrap();
        let mut mem = TargetMemory::new("big.example.test").unwrap();
        for i in 0..40 {
            mem.add_fact(
                TargetFactKind::Endpoint,
                format!("GET /api/v1/resource/{i}/details/history"),
                100 + i,
            );
        }
        let stats = save_target_sharded(dir.path(), &mem, 256).unwrap();
        assert!(stats.parts > 2, "expected multiple parts, got {}", stats.parts);
        assert!(dir.path().join("big.example.test.g00000001.part0001.kmem.lz4").is_file());

        // Second generation writes distinct shard names and cleans up generation 1 only after commit.
        mem.add_fact(TargetFactKind::Endpoint, "GET /api/v1/extra", 200);
        let stats2 = save_target_sharded(dir.path(), &mem, 256).unwrap();
        assert!(!dir.path().join("big.example.test.g00000001.part0001.kmem.lz4").exists());
        assert!(dir.path().join("big.example.test.g00000002.part0001.kmem.lz4").is_file());
        assert!(stats2.parts >= stats.parts);

        // list_targets reports exactly 1 target with aggregated size & parts count.
        let listed = list_targets(dir.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].parts, stats2.parts);
        assert_eq!(listed[0].facts_count, 41);

        // load_or_create_target reassembles transparently.
        let reloaded = load_or_create_target(dir.path(), "big.example.test").unwrap();
        assert_eq!(reloaded, mem);

        // search_all finds matches across multi-part files.
        let hits = search_all(dir.path(), "resource/39", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target, "big.example.test");

        // Saving under a single part cleans up stale generation shard files.
        let single = save_target_sharded(dir.path(), &mem, MAX_TARGET_MEMORY_BYTES).unwrap();
        assert_eq!(single.parts, 1);
        assert!(!dir.path().join("big.example.test.g00000002.part0001.kmem.lz4").exists());
    }

    #[test]
    fn legacy_kmem_without_graph_deserializes_and_record_test_populates_graph() {
        // Simulate a v1 .kmem.lz4 payload without schema_version or graph fields.
        let legacy_json = br#"{
            "target": "legacy.example",
            "tech_stack": ["nginx"],
            "auth_notes": [],
            "facts": [{"kind": "tech", "text": "nginx", "recorded_at": 1}],
            "refinements": [],
            "matrix": {"entries": {}},
            "updated_at": 1
        }"#;
        let compressed = lz4_flex::block::compress_prepend_size(legacy_json);
        let mut mem = decode_lz4(&compressed).unwrap();
        assert_eq!(mem.schema_version, 0);
        assert!(mem.graph.is_empty());

        let prov = KiboProvenance {
            worker: "worker".into(),
            tool: Some("send_repeater".into()),
            intent_id: Some(1),
            recorded_at: 42,
        };
        let st1 = mem
            .record_test(
                "POST",
                "/api/checkout",
                BugClass::PriceManipulation,
                TestStatus::Refuted,
                Some("server recounts subtotal".into()),
                Some("hist#42".into()),
                Some(prov.clone()),
                42,
            )
            .unwrap();
        assert_eq!(st1, UpsertStatus::Created);
        assert_eq!(mem.schema_version, TARGET_MEMORY_SCHEMA_VERSION);
        assert!(mem.graph.nodes.contains_key("endpoint:POST /api/checkout"));
        assert!(mem.graph.nodes.contains_key("bug_class:price_manipulation"));
        assert!(mem.graph.nodes.contains_key("evidence:hist#42"));

        // Repeating the exact same record_test returns Unchanged.
        let st2 = mem
            .record_test(
                "POST",
                "/api/checkout",
                BugClass::PriceManipulation,
                TestStatus::Refuted,
                Some("server recounts subtotal".into()),
                Some("hist#42".into()),
                Some(prov),
                99,
            )
            .unwrap();
        assert_eq!(st2, UpsertStatus::Unchanged);
        assert!(mem.to_compact_prompt(5).contains("graph:"));
    }

    #[test]
    fn location_reference_validates_compact_url_and_rejects_blobs() {
        let loc = normalize_location("https://example.com/assets/js/01.js:50:100").unwrap();
        assert_eq!(loc, "https://example.com/assets/js/01.js:50:100");
        assert!(normalize_location("assets/js/01.js:50:100").is_err());
        assert!(normalize_location("https://example.com/app.js\nconsole.log(1)").is_err());
        assert!(normalize_location("https://example.com/<script>alert(1)</script>").is_err());

        let mut mem = TargetMemory::new("example.com").unwrap();
        assert!(mem.add_fact_with_location_and_provenance(
            TargetFactKind::Js,
            "References /api/internal/export",
            Some(loc.clone()),
            None,
            10,
        ));
        assert_eq!(mem.facts[0].location.as_deref(), Some(loc.as_str()));
        assert!(mem.to_compact_prompt(5).contains(&loc));
        let node = mem.graph.nodes.get("js:References /api/internal/export").unwrap();
        assert_eq!(node.attrs.get("location").map(String::as_str), Some(loc.as_str()));
    }

    #[test]
    fn search_all_filtered_finds_graph_nodes_and_edges_across_targets() {
        let dir = tempfile::tempdir().unwrap();

        let mut m1 = TargetMemory::new("alpha.example").unwrap();
        m1.add_fact_with_location_and_provenance(
            TargetFactKind::Js,
            "Admin export call",
            Some("https://alpha.example/assets/js/01.js:50:100".into()),
            None,
            10,
        );
        m1.record_test(
            "POST",
            "/api/checkout",
            BugClass::PriceManipulation,
            TestStatus::Refuted,
            Some("Server recomputes total".into()),
            Some("hist#9".into()),
            None,
            11,
        )
        .unwrap();
        save_target(dir.path(), &m1).unwrap();

        let mut m2 = TargetMemory::new("beta.example").unwrap();
        m2.graph
            .upsert_node("endpoint", "GET /api/admin", Some("Admin API"), BTreeMap::new(), None, 20)
            .unwrap();
        save_target(dir.path(), &m2).unwrap();

        // Filter by node kind with empty query => finds matching graph nodes across all targets.
        let js_hits = search_all_filtered(dir.path(), "", Some("js"), None, 10).unwrap();
        assert_eq!(js_hits.len(), 1);
        assert_eq!(js_hits[0].target, "alpha.example");
        assert_eq!(js_hits[0].section, "graph_node");
        assert_eq!(js_hits[0].id.as_deref(), Some("js:Admin export call"));
        assert!(js_hits[0].snippet.contains("01.js:50:100"));

        // Filter by edge_type with empty query => finds matching graph edges across all targets.
        let edge_hits = search_all_filtered(dir.path(), "", None, Some("REFUTED_BY"), 10).unwrap();
        assert_eq!(edge_hits.len(), 1);
        assert_eq!(edge_hits[0].target, "alpha.example");
        assert_eq!(edge_hits[0].section, "graph_edge");
        assert!(edge_hits[0].snippet.contains("-[REFUTED_BY]->"));

        // General search across both targets matches graph nodes too.
        let admin_hits = search_all_filtered(dir.path(), "admin", None, None, 10).unwrap();
        assert!(admin_hits.iter().any(|h| h.target == "alpha.example"));
        assert!(admin_hits.iter().any(|h| h.target == "beta.example"));
    }
}

fn combine_status(a: UpsertStatus, b: UpsertStatus) -> UpsertStatus {
    match (a, b) {
        (UpsertStatus::Created, _) | (_, UpsertStatus::Created) => UpsertStatus::Created,
        (UpsertStatus::Updated, _) | (_, UpsertStatus::Updated) => UpsertStatus::Updated,
        _ => UpsertStatus::Unchanged,
    }
}
