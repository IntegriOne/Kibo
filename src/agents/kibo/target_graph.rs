//! Graph-first per-target knowledge store embedded inside [`super::target_memory::TargetMemory`].
//!
//! Inspired by `reference/codebase-memory-mcp`:
//! - **Stable content identity**: nodes are keyed by `"{kind}:{key}"` and edges by
//!   `"{from}|{EDGE_TYPE}|{to}"` (never fragile sequence numbers).
//! - **Incremental content hashing**: canonical SHA-256 `content_hash` ignores
//!   timestamps so unchanged upserts return [`UpsertStatus::Unchanged`] and callers
//!   can skip rewriting `.kmem.lz4`.
//! - **Bounded storage**: hard caps on node count, edge count, attributes, field
//!   lengths, and BFS traversal depth prevent memory or CPU DoS.
//! - **Structured queries**: [`TargetGraph::outline`], [`TargetGraph::trace`],
//!   [`TargetGraph::coverage`], and [`TargetGraph::search`].

use super::facts::KiboProvenance;
use super::journal::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_GRAPH_NODES: usize = 4_096;
pub const MAX_GRAPH_EDGES: usize = 16_384;
pub const MAX_ATTRS_PER_ITEM: usize = 32;
pub const MAX_FIELD_LEN: usize = 256;
pub const MAX_TRACE_DEPTH: usize = 5;
pub const DEFAULT_TRACE_DEPTH: usize = 2;

/// Outcome of an incremental node or edge upsert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpsertStatus {
    Created,
    Updated,
    Unchanged,
}

impl UpsertStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
        }
    }

    pub const fn changed(self) -> bool {
        !matches!(self, Self::Unchanged)
    }
}

/// Traversal direction for [`TargetGraph::trace`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceDirection {
    In,
    Out,
    #[default]
    Both,
}

impl TraceDirection {
    pub fn from_label(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "in" | "inbound" | "incoming" => Some(Self::In),
            "out" | "outbound" | "outgoing" => Some(Self::Out),
            "both" | "all" | "any" => Some(Self::Both),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
            Self::Both => "both",
        }
    }
}

/// Entity stored inside a target's knowledge graph.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub key: String,
    pub name: String,
    pub attrs: BTreeMap<String, String>,
    pub content_hash: String,
    pub provenance: Option<KiboProvenance>,
    pub first_seen: u64,
    pub last_seen: u64,
}

/// Directed, typed, deduplicated relationship between two node IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub edge_type: String,
    pub props: BTreeMap<String, String>,
    pub content_hash: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: u32,
}

/// Per-target knowledge graph persisted inside `.kmem.lz4`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetGraph {
    pub nodes: BTreeMap<String, GraphNode>,
    pub edges: BTreeMap<String, GraphEdge>,
}

/// Connectivity entry in [`GraphOutline`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub degree: usize,
}

/// High-level summary of a target's knowledge graph (analog `get_architecture`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOutline {
    pub node_count: usize,
    pub edge_count: usize,
    pub doc_digest: String,
    pub kinds: BTreeMap<String, usize>,
    pub edge_types: BTreeMap<String, usize>,
    pub top_connected: Vec<ConnectedNode>,
}

/// Single step discovered during a bounded BFS [`TargetGraph::trace`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEdge {
    pub depth: usize,
    pub from: String,
    pub to: String,
    pub edge_type: String,
    pub props: BTreeMap<String, String>,
    pub count: u32,
}

/// Bounded BFS result (analog `trace_path` / neighbors).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceResult {
    pub start: String,
    pub depth: usize,
    pub direction: String,
    pub visited_nodes: Vec<GraphNode>,
    pub edges: Vec<TraceEdge>,
    pub truncated: bool,
}

/// Coverage gap report (analog `check_index_coverage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCoverage {
    pub total_endpoints: usize,
    pub tested_endpoints: usize,
    pub endpoints_without_tests: Vec<String>,
    pub findings_without_evidence: Vec<String>,
    pub untested_bug_classes: Vec<String>,
    pub nodes_without_provenance: usize,
    pub truncated: bool,
}

/// Filter parameters for [`TargetGraph::search`].
#[derive(Clone, Debug, Default)]
pub struct GraphSearchQuery<'a> {
    pub query: &'a str,
    pub kind: Option<&'a str>,
    pub edge_type: Option<&'a str>,
}

/// Matching nodes and edges returned by [`TargetGraph::search`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSearchResult {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub truncated: bool,
}

fn clamp_field(raw: &str, max_len: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_len {
        return trimmed.to_owned();
    }
    trimmed.chars().take(max_len).collect()
}

pub const MAX_NODE_ID_LEN: usize = 64 + 1 + MAX_FIELD_LEN;

pub fn normalize_kind(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_lowercase().replace(' ', "_");
    if clean.is_empty() {
        return Err("node kind cannot be empty".into());
    }
    if clean.chars().count() > 64 {
        return Err("node kind exceeds maximum length of 64 characters".into());
    }
    Ok(clean)
}

pub fn normalize_key(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("node key cannot be empty".into());
    }
    if clean.chars().count() > MAX_FIELD_LEN {
        return Err(format!(
            "node key exceeds maximum length of {MAX_FIELD_LEN} characters"
        ));
    }
    Ok(clean.to_owned())
}

pub fn normalize_node_id(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("node id cannot be empty".into());
    }
    if clean.chars().count() > MAX_NODE_ID_LEN {
        return Err(format!(
            "node id exceeds maximum length of {MAX_NODE_ID_LEN} characters"
        ));
    }
    Ok(clean.to_owned())
}

pub fn normalize_edge_type(raw: &str) -> Result<String, String> {
    let clean = raw.trim().to_ascii_uppercase().replace([' ', '-'], "_");
    if clean.is_empty() {
        return Err("edge_type cannot be empty".into());
    }
    if clean.chars().count() > 64 {
        return Err("edge_type exceeds maximum length of 64 characters".into());
    }
    Ok(clean)
}

pub fn node_id(kind: &str, key: &str) -> Result<String, String> {
    let k = normalize_kind(kind)?;
    let v = normalize_key(key)?;
    Ok(format!("{k}:{v}"))
}

pub fn edge_id(from: &str, edge_type: &str, to: &str) -> Result<String, String> {
    let f = normalize_node_id(from)?;
    let t = normalize_node_id(to)?;
    let et = normalize_edge_type(edge_type)?;
    Ok(format!("{f}|{et}|{t}"))
}

fn sanitize_map(input: BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    if input.len() > MAX_ATTRS_PER_ITEM {
        return Err(format!(
            "attribute map exceeds maximum of {MAX_ATTRS_PER_ITEM} entries"
        ));
    }
    let mut out = BTreeMap::new();
    for (k, v) in input {
        let ck = clamp_field(&k, 64);
        if ck.is_empty() {
            continue;
        }
        out.insert(ck, clamp_field(&v, MAX_FIELD_LEN));
    }
    Ok(out)
}

fn node_content_hash(kind: &str, key: &str, name: &str, attrs: &BTreeMap<String, String>) -> String {
    let mut canonical = String::with_capacity(kind.len() + key.len() + name.len() + attrs.len() * 16);
    canonical.push_str("node:v1\n");
    canonical.push_str(kind);
    canonical.push('\n');
    canonical.push_str(key);
    canonical.push('\n');
    canonical.push_str(name);
    canonical.push('\n');
    for (k, v) in attrs {
        canonical.push_str(k);
        canonical.push('=');
        canonical.push_str(v);
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())
}

fn edge_content_hash(from: &str, to: &str, edge_type: &str, props: &BTreeMap<String, String>) -> String {
    let mut canonical =
        String::with_capacity(from.len() + to.len() + edge_type.len() + props.len() * 16);
    canonical.push_str("edge:v1\n");
    canonical.push_str(from);
    canonical.push('\n');
    canonical.push_str(edge_type);
    canonical.push('\n');
    canonical.push_str(to);
    canonical.push('\n');
    for (k, v) in props {
        canonical.push_str(k);
        canonical.push('=');
        canonical.push_str(v);
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

impl TargetGraph {
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.edges.is_empty()
    }

    /// Upserts a node keyed by `"{kind}:{key}"`. Returns [`UpsertStatus::Unchanged`]
    /// when canonical `(kind, key, name, merged attrs)` hash matches the stored node.
    pub fn upsert_node(
        &mut self,
        kind: &str,
        key: &str,
        name: Option<&str>,
        attrs: BTreeMap<String, String>,
        provenance: Option<KiboProvenance>,
        now_ts: u64,
    ) -> Result<(String, UpsertStatus), String> {
        let kind = normalize_kind(kind)?;
        let key = normalize_key(key)?;
        let id = format!("{kind}:{key}");
        let incoming_attrs = sanitize_map(attrs)?;

        if let Some(existing) = self.nodes.get_mut(&id) {
            let mut merged_attrs = existing.attrs.clone();
            for (k, v) in incoming_attrs {
                merged_attrs.insert(k, v);
            }
            if merged_attrs.len() > MAX_ATTRS_PER_ITEM {
                return Err(format!(
                    "merged node attrs exceed maximum of {MAX_ATTRS_PER_ITEM} entries"
                ));
            }
            let next_name = name
                .map(|n| clamp_field(n, MAX_FIELD_LEN))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| existing.name.clone());
            let next_hash = node_content_hash(&kind, &key, &next_name, &merged_attrs);
            if next_hash == existing.content_hash {
                return Ok((id, UpsertStatus::Unchanged));
            }
            existing.name = next_name;
            existing.attrs = merged_attrs;
            existing.content_hash = next_hash;
            if provenance.is_some() {
                existing.provenance = provenance;
            }
            existing.last_seen = now_ts;
            return Ok((id, UpsertStatus::Updated));
        }

        if self.nodes.len() >= MAX_GRAPH_NODES {
            return Err(format!(
                "target graph node limit reached ({MAX_GRAPH_NODES})"
            ));
        }
        let clean_name = name
            .map(|n| clamp_field(n, MAX_FIELD_LEN))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| key.clone());
        let hash = node_content_hash(&kind, &key, &clean_name, &incoming_attrs);
        self.nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                kind,
                key,
                name: clean_name,
                attrs: incoming_attrs,
                content_hash: hash,
                provenance,
                first_seen: now_ts,
                last_seen: now_ts,
            },
        );
        Ok((id, UpsertStatus::Created))
    }

    /// Upserts a directed edge keyed by `(from, edge_type, to)`. Merges `props` and
    /// increments `count` only when creating or changing the canonical content hash.
    pub fn upsert_edge(
        &mut self,
        from: &str,
        to: &str,
        edge_type: &str,
        props: BTreeMap<String, String>,
        now_ts: u64,
    ) -> Result<(String, UpsertStatus), String> {
        let from = normalize_node_id(from)?;
        let to = normalize_node_id(to)?;
        let edge_type = normalize_edge_type(edge_type)?;
        let id = format!("{from}|{edge_type}|{to}");
        let incoming_props = sanitize_map(props)?;

        if let Some(existing) = self.edges.get_mut(&id) {
            let mut merged_props = existing.props.clone();
            for (k, v) in incoming_props {
                merged_props.insert(k, v);
            }
            if merged_props.len() > MAX_ATTRS_PER_ITEM {
                return Err(format!(
                    "merged edge props exceed maximum of {MAX_ATTRS_PER_ITEM} entries"
                ));
            }
            let next_hash = edge_content_hash(&from, &to, &edge_type, &merged_props);
            if next_hash == existing.content_hash {
                return Ok((id, UpsertStatus::Unchanged));
            }
            existing.props = merged_props;
            existing.content_hash = next_hash;
            existing.last_seen = now_ts;
            existing.count = existing.count.saturating_add(1);
            return Ok((id, UpsertStatus::Updated));
        }

        if self.edges.len() >= MAX_GRAPH_EDGES {
            return Err(format!(
                "target graph edge limit reached ({MAX_GRAPH_EDGES})"
            ));
        }
        let hash = edge_content_hash(&from, &to, &edge_type, &incoming_props);
        self.edges.insert(
            id.clone(),
            GraphEdge {
                from,
                to,
                edge_type,
                props: incoming_props,
                content_hash: hash,
                first_seen: now_ts,
                last_seen: now_ts,
                count: 1,
            },
        );
        Ok((id, UpsertStatus::Created))
    }

    /// Computes a deterministic SHA-256 digest over all node and edge content hashes
    /// (ignoring timestamps), suitable for tamper-evident run journals.
    pub fn doc_digest(&self) -> String {
        let mut buf = String::with_capacity((self.nodes.len() + self.edges.len()) * 65 + 16);
        buf.push_str("graph:v1\n");
        for (id, n) in &self.nodes {
            buf.push_str("N:");
            buf.push_str(id);
            buf.push('=');
            buf.push_str(&n.content_hash);
            buf.push('\n');
        }
        for (id, e) in &self.edges {
            buf.push_str("E:");
            buf.push_str(id);
            buf.push('=');
            buf.push_str(&e.content_hash);
            buf.push('\n');
        }
        sha256_hex(buf.as_bytes())
    }

    /// Returns a structural summary of node kinds, edge types, and most-connected nodes.
    pub fn outline(&self, top_connected: usize) -> GraphOutline {
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        for n in self.nodes.values() {
            *kinds.entry(n.kind.clone()).or_insert(0) += 1;
        }
        let mut edge_types: BTreeMap<String, usize> = BTreeMap::new();
        let mut degrees: BTreeMap<&str, usize> = BTreeMap::new();
        for e in self.edges.values() {
            *edge_types.entry(e.edge_type.clone()).or_insert(0) += 1;
            *degrees.entry(e.from.as_str()).or_insert(0) += 1;
            *degrees.entry(e.to.as_str()).or_insert(0) += 1;
        }
        let mut top: Vec<ConnectedNode> = degrees
            .into_iter()
            .map(|(id, degree)| {
                if let Some(n) = self.nodes.get(id) {
                    ConnectedNode {
                        id: n.id.clone(),
                        kind: n.kind.clone(),
                        name: n.name.clone(),
                        degree,
                    }
                } else {
                    ConnectedNode {
                        id: id.to_owned(),
                        kind: id.split_once(':').map(|(k, _)| k).unwrap_or("unknown").to_owned(),
                        name: id.to_owned(),
                        degree,
                    }
                }
            })
            .collect();
        top.sort_by(|a, b| b.degree.cmp(&a.degree).then_with(|| a.id.cmp(&b.id)));
        top.truncate(top_connected);

        GraphOutline {
            node_count: self.nodes.len(),
            edge_count: self.edges.len(),
            doc_digest: self.doc_digest(),
            kinds,
            edge_types,
            top_connected: top,
        }
    }

    /// Bounded BFS traversal from `start` up to `depth` (clamped `1..=MAX_TRACE_DEPTH`).
    pub fn trace(
        &self,
        start: &str,
        depth: usize,
        direction: TraceDirection,
        edge_types: &[String],
        max_results: usize,
    ) -> TraceResult {
        let start_clean = start.trim();
        let max_depth = depth.clamp(1, MAX_TRACE_DEPTH);
        let limit = max_results.clamp(1, 200);
        let allowed_types: BTreeSet<String> = edge_types
            .iter()
            .filter_map(|t| normalize_edge_type(t).ok())
            .collect();

        // Allow passing either exact node ID (`endpoint:POST /a`) or bare key suffix (`POST /a`).
        let resolved_start = if self.nodes.contains_key(start_clean) {
            start_clean.to_owned()
        } else if let Some(found) = self
            .nodes
            .values()
            .find(|n| n.key.eq_ignore_ascii_case(start_clean))
        {
            found.id.clone()
        } else {
            start_clean.to_owned()
        };

        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut out_edges: Vec<TraceEdge> = Vec::new();
        let mut seen_edges: BTreeSet<String> = BTreeSet::new();
        let mut truncated = false;

        visited.insert(resolved_start.clone());
        queue.push_back((resolved_start.clone(), 0));

        while let Some((current, cur_depth)) = queue.pop_front() {
            if cur_depth >= max_depth {
                continue;
            }
            for (eid, edge) in &self.edges {
                if !allowed_types.is_empty() && !allowed_types.contains(&edge.edge_type) {
                    continue;
                }
                let matches_out =
                    matches!(direction, TraceDirection::Out | TraceDirection::Both)
                        && edge.from == current;
                let matches_in =
                    matches!(direction, TraceDirection::In | TraceDirection::Both)
                        && edge.to == current;
                if !matches_out && !matches_in {
                    continue;
                }
                if seen_edges.insert(eid.clone()) {
                    if out_edges.len() >= limit {
                        truncated = true;
                        break;
                    }
                    out_edges.push(TraceEdge {
                        depth: cur_depth + 1,
                        from: edge.from.clone(),
                        to: edge.to.clone(),
                        edge_type: edge.edge_type.clone(),
                        props: edge.props.clone(),
                        count: edge.count,
                    });
                }
                let next = if matches_out { &edge.to } else { &edge.from };
                if visited.len() < limit && visited.insert(next.clone()) {
                    queue.push_back((next.clone(), cur_depth + 1));
                } else if matches_in && matches_out && edge.from != current {
                    if visited.len() < limit && visited.insert(edge.from.clone()) {
                        queue.push_back((edge.from.clone(), cur_depth + 1));
                    }
                }
            }
            if truncated {
                break;
            }
        }

        let visited_nodes: Vec<GraphNode> = visited
            .iter()
            .filter_map(|id| self.nodes.get(id).cloned())
            .collect();

        TraceResult {
            start: resolved_start,
            depth: max_depth,
            direction: direction.label().to_owned(),
            visited_nodes,
            edges: out_edges,
            truncated,
        }
    }

    /// Computes explicit coverage gaps: endpoints without `TESTS` edges, findings
    /// without `EVIDENCED_BY` edges, `bug_class` nodes with no incoming `TESTS` edge,
    /// and nodes lacking provenance metadata.
    pub fn coverage(&self, limit: usize) -> GraphCoverage {
        let cap = limit.clamp(1, 200);
        let mut tested_endpoint_ids: BTreeSet<&str> = BTreeSet::new();
        let mut tested_bug_ids: BTreeSet<&str> = BTreeSet::new();
        let mut evidenced_finding_ids: BTreeSet<&str> = BTreeSet::new();

        for edge in self.edges.values() {
            match edge.edge_type.as_str() {
                "TESTS" | "REFUTED_BY" | "CONFIRMED_BY" => {
                    // A cell locked in `testing` is in-progress, not yet settled/tested.
                    if edge.edge_type == "TESTS"
                        && edge.props.get("status").map(String::as_str) == Some("testing")
                    {
                        continue;
                    }
                    if edge.from.starts_with("endpoint:") {
                        tested_endpoint_ids.insert(edge.from.as_str());
                    }
                    if edge.to.starts_with("bug_class:") {
                        tested_bug_ids.insert(edge.to.as_str());
                    }
                }
                "EVIDENCED_BY" => {
                    evidenced_finding_ids.insert(edge.from.as_str());
                }
                _ => {}
            }
        }

        let mut total_endpoints = 0usize;
        let mut tested_endpoints = 0usize;
        let mut endpoints_without_tests = Vec::new();
        let mut findings_without_evidence = Vec::new();
        let mut untested_bug_classes = Vec::new();
        let mut nodes_without_provenance = 0usize;
        let mut truncated = false;

        for node in self.nodes.values() {
            if node.provenance.is_none() {
                nodes_without_provenance += 1;
            }
            match node.kind.as_str() {
                "endpoint" => {
                    total_endpoints += 1;
                    if tested_endpoint_ids.contains(node.id.as_str()) {
                        tested_endpoints += 1;
                    } else if endpoints_without_tests.len() < cap {
                        endpoints_without_tests.push(node.id.clone());
                    } else {
                        truncated = true;
                    }
                }
                "finding" => {
                    if !evidenced_finding_ids.contains(node.id.as_str()) {
                        if findings_without_evidence.len() < cap {
                            findings_without_evidence.push(node.id.clone());
                        } else {
                            truncated = true;
                        }
                    }
                }
                "bug_class" => {
                    if !tested_bug_ids.contains(node.id.as_str()) {
                        if untested_bug_classes.len() < cap {
                            untested_bug_classes.push(node.id.clone());
                        } else {
                            truncated = true;
                        }
                    }
                }
                _ => {}
            }
        }

        GraphCoverage {
            total_endpoints,
            tested_endpoints,
            endpoints_without_tests,
            findings_without_evidence,
            untested_bug_classes,
            nodes_without_provenance,
            truncated,
        }
    }

    /// Searches graph nodes and edges with optional `kind`, `edge_type`, and ASCII CI text filter.
    pub fn search(&self, filter: &GraphSearchQuery<'_>, limit: usize) -> GraphSearchResult {
        let cap = limit.clamp(1, 200);
        let q = filter.query.trim();
        let kind_filter = filter
            .kind
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let edge_filter = filter
            .edge_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| normalize_edge_type(s).ok());

        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut truncated = false;

        if edge_filter.is_none() {
            for node in self.nodes.values() {
                if let Some(ref kf) = kind_filter
                    && !node.kind.eq_ignore_ascii_case(kf)
                {
                    continue;
                }
                let matched = q.is_empty()
                    || contains_ascii_ci(&node.id, q)
                    || contains_ascii_ci(&node.name, q)
                    || contains_ascii_ci(&node.key, q)
                    || node
                        .attrs
                        .iter()
                        .any(|(k, v)| contains_ascii_ci(k, q) || contains_ascii_ci(v, q));
                if matched {
                    if nodes.len() >= cap {
                        truncated = true;
                        break;
                    }
                    nodes.push(node.clone());
                }
            }
        }

        if kind_filter.is_none() {
            for edge in self.edges.values() {
                if let Some(ref ef) = edge_filter
                    && &edge.edge_type != ef
                {
                    continue;
                }
                let matched = q.is_empty()
                    || contains_ascii_ci(&edge.from, q)
                    || contains_ascii_ci(&edge.to, q)
                    || contains_ascii_ci(&edge.edge_type, q)
                    || edge
                        .props
                        .iter()
                        .any(|(k, v)| contains_ascii_ci(k, q) || contains_ascii_ci(v, q));
                if matched {
                    if edges.len() >= cap {
                        truncated = true;
                        break;
                    }
                    edges.push(edge.clone());
                }
            }
        }

        GraphSearchResult {
            nodes,
            edges,
            truncated,
        }
    }

    /// Concise prompt digest of graph size and top untested endpoint gaps.
    pub fn compact_summary(&self, max_gaps: usize) -> String {
        use std::fmt::Write as _;
        if self.is_empty() {
            return String::new();
        }
        let cov = self.coverage(max_gaps.max(1));
        let mut out = format!(
            "  graph: {} nodes, {} edges (endpoints tested {}/{}, findings w/o evidence={}, digest={})\n",
            self.nodes.len(),
            self.edges.len(),
            cov.tested_endpoints,
            cov.total_endpoints,
            cov.findings_without_evidence.len(),
            &self.doc_digest()[..12]
        );
        if !cov.endpoints_without_tests.is_empty() {
            let _ = writeln!(
                out,
                "  graph untested endpoints: {}",
                cov.endpoints_without_tests.join(", ")
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prov(tool: &str) -> KiboProvenance {
        KiboProvenance {
            worker: "worker".into(),
            tool: Some(tool.into()),
            intent_id: Some(7),
            recorded_at: 100,
        }
    }

    #[test]
    fn node_and_edge_upsert_is_incremental_and_deduplicates() {
        let mut g = TargetGraph::default();
        let mut attrs = BTreeMap::new();
        attrs.insert("method".into(), "POST".into());

        let (id1, s1) = g
            .upsert_node("endpoint", "POST /api/checkout", Some("Checkout"), attrs.clone(), Some(prov("send_repeater")), 10)
            .unwrap();
        assert_eq!(id1, "endpoint:POST /api/checkout");
        assert_eq!(s1, UpsertStatus::Created);

        // Same canonical content at a later timestamp => Unchanged.
        let (_, s2) = g
            .upsert_node("endpoint", "POST /api/checkout", Some("Checkout"), attrs, Some(prov("send_repeater")), 999)
            .unwrap();
        assert_eq!(s2, UpsertStatus::Unchanged);
        assert_eq!(g.nodes.get(&id1).unwrap().last_seen, 10);

        // Changed attribute => Updated.
        let mut attrs2 = BTreeMap::new();
        attrs2.insert("auth".into(), "required".into());
        let (_, s3) = g
            .upsert_node("endpoint", "POST /api/checkout", None, attrs2, None, 200)
            .unwrap();
        assert_eq!(s3, UpsertStatus::Updated);
        assert_eq!(g.nodes.get(&id1).unwrap().attrs.len(), 2);

        // Edge dedup + count increment only on change.
        let mut props = BTreeMap::new();
        props.insert("status".into(), "testing".into());
        let (eid, es1) = g
            .upsert_edge(&id1, "bug_class:price_manipulation", "tests", props.clone(), 10)
            .unwrap();
        assert_eq!(eid, "endpoint:POST /api/checkout|TESTS|bug_class:price_manipulation");
        assert_eq!(es1, UpsertStatus::Created);
        assert_eq!(g.edges.get(&eid).unwrap().count, 1);

        let (_, es2) = g
            .upsert_edge(&id1, "bug_class:price_manipulation", "TESTS", props, 50)
            .unwrap();
        assert_eq!(es2, UpsertStatus::Unchanged);
        assert_eq!(g.edges.get(&eid).unwrap().count, 1);

        let mut props2 = BTreeMap::new();
        props2.insert("status".into(), "refuted".into());
        let (_, es3) = g
            .upsert_edge(&id1, "bug_class:price_manipulation", "TESTS", props2, 60)
            .unwrap();
        assert_eq!(es3, UpsertStatus::Updated);
        assert_eq!(g.edges.get(&eid).unwrap().count, 2);
    }

    #[test]
    fn trace_bfs_respects_depth_direction_and_edge_filter() {
        let mut g = TargetGraph::default();
        g.upsert_node("host", "shop.test", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_node("endpoint", "POST /checkout", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_node("bug_class", "price_manipulation", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_node("evidence", "hist#42", None, BTreeMap::new(), None, 1).unwrap();

        g.upsert_edge("host:shop.test", "endpoint:POST /checkout", "EXPOSES", BTreeMap::new(), 1).unwrap();
        g.upsert_edge("endpoint:POST /checkout", "bug_class:price_manipulation", "TESTS", BTreeMap::new(), 1).unwrap();
        g.upsert_edge("endpoint:POST /checkout", "evidence:hist#42", "EVIDENCED_BY", BTreeMap::new(), 1).unwrap();

        let d1 = g.trace("host:shop.test", 1, TraceDirection::Out, &[], 20);
        assert_eq!(d1.edges.len(), 1);
        assert_eq!(d1.edges[0].edge_type, "EXPOSES");

        let d2 = g.trace("host:shop.test", 2, TraceDirection::Out, &[], 20);
        assert_eq!(d2.edges.len(), 3);

        let filtered = g.trace(
            "POST /checkout",
            2,
            TraceDirection::Out,
            &["EVIDENCED_BY".into()],
            20,
        );
        assert_eq!(filtered.edges.len(), 1);
        assert_eq!(filtered.edges[0].to, "evidence:hist#42");

        let inbound = g.trace("endpoint:POST /checkout", 1, TraceDirection::In, &[], 20);
        assert_eq!(inbound.edges.len(), 1);
        assert_eq!(inbound.edges[0].from, "host:shop.test");
    }

    #[test]
    fn coverage_and_outline_identify_gaps() {
        let mut g = TargetGraph::default();
        g.upsert_node("endpoint", "GET /tested", None, BTreeMap::new(), Some(prov("get_site_map")), 1).unwrap();
        g.upsert_node("endpoint", "GET /untested", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_node("finding", "idor-1", None, BTreeMap::new(), Some(prov("create_issue")), 1).unwrap();
        g.upsert_node("bug_class", "sqli", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_node("bug_class", "xss_reflected", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_edge("endpoint:GET /tested", "bug_class:sqli", "TESTS", BTreeMap::new(), 1).unwrap();

        let cov = g.coverage(20);
        assert_eq!(cov.total_endpoints, 2);
        assert_eq!(cov.tested_endpoints, 1);
        assert_eq!(cov.endpoints_without_tests, vec!["endpoint:GET /untested"]);
        assert_eq!(cov.findings_without_evidence, vec!["finding:idor-1"]);
        assert_eq!(cov.untested_bug_classes, vec!["bug_class:xss_reflected"]);
        assert_eq!(cov.nodes_without_provenance, 3);

        let outline = g.outline(3);
        assert_eq!(outline.node_count, 5);
        assert_eq!(outline.edge_count, 1);
        assert_eq!(outline.top_connected[0].degree, 1);
        assert!(g.compact_summary(5).contains("endpoints tested 1/2"));
    }

    #[test]
    fn search_filters_by_kind_edge_type_and_text() {
        let mut g = TargetGraph::default();
        let mut a = BTreeMap::new();
        a.insert("framework".into(), "Next.js".into());
        g.upsert_node("tech", "nextjs", Some("Next.js 15"), a, None, 1).unwrap();
        g.upsert_node("endpoint", "POST /pay", None, BTreeMap::new(), None, 1).unwrap();
        g.upsert_edge("endpoint:POST /pay", "tech:nextjs", "USES_TECH", BTreeMap::new(), 1).unwrap();

        let r_kind = g.search(&GraphSearchQuery { query: "next", kind: Some("tech"), edge_type: None }, 10);
        assert_eq!(r_kind.nodes.len(), 1);
        assert!(r_kind.edges.is_empty());

        let r_edge = g.search(&GraphSearchQuery { query: "", kind: None, edge_type: Some("uses_tech") }, 10);
        assert!(r_edge.nodes.is_empty());
        assert_eq!(r_edge.edges.len(), 1);
    }

    #[test]
    fn attr_cap_rejects_oversized_maps() {
        let mut g = TargetGraph::default();
        let mut attrs = BTreeMap::new();
        for i in 0..=MAX_ATTRS_PER_ITEM {
            attrs.insert(format!("k{i}"), "v".into());
        }
        assert!(g.upsert_node("endpoint", "GET /x", None, attrs, None, 1).is_err());
    }
}
