//! Hierarchical deduplicated site map model from opensuite.target.SiteMap.

use crate::core::{
    http_service::HttpService,
    log_entry::{LogEntry, lock as lock_entry},
    message_store::Entry,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use url::Position;

/// Maximum path segment nesting depth before trailing segments fold into one node.
/// Raised to 512 so deeply nested API/web paths remain fully browsable while still
/// guarding against pathological path-bomb inputs.
pub const MAX_DEPTH: usize = 512;

// Borrow the canonical origin for ordinary HTTP URLs. Never include userinfo.
fn origin_key(e: &crate::Entry) -> std::borrow::Cow<'_, str> {
    let url = &e.url;
    if matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
    {
        (&url[..Position::AfterPort]).into()
    } else {
        e.origin().into()
    }
}

/// Stable identity shared by URL navigation, crawl paths and Contents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SiteKey {
    pub origin: String,
    pub path: String,
    pub variant: Option<(String, Option<String>)>,
}

impl SiteKey {
    /// A resource distinguishes the method, encoded path and exact query.
    pub fn resource(entry: &crate::Entry) -> Self {
        Self {
            origin: origin_key(entry).into_owned(),
            path: entry.url.path().into(),
            variant: Some((entry.method.clone(), entry.url.query().map(str::to_owned))),
        }
    }

    pub fn host(origin: String) -> Self {
        Self {
            origin,
            ..Default::default()
        }
    }
    pub fn scope_url(&self) -> Option<url::Url> {
        url::Url::parse(&format!("{}{}", self.origin, self.path)).ok()
    }
    pub fn is_host(&self) -> bool {
        !self.origin.is_empty() && self.path.is_empty() && self.variant.is_none()
    }
    pub fn matches(&self, e: &crate::Entry) -> bool {
        if self.origin != origin_key(e) {
            return false;
        }
        if let Some((method, q)) = &self.variant {
            self.path == e.url.path() && *method == e.method && e.url.query() == q.as_deref()
        } else {
            self.contains_path(e.url.path())
        }
    }
    fn contains_path(&self, path: &str) -> bool {
        self.path.is_empty()
            || path == self.path
            || path
                .strip_prefix(&self.path)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }
    pub fn contains_issue(&self, path: &str, query: &str) -> bool {
        if let Some((_, q)) = &self.variant {
            self.path == path && q.as_deref().unwrap_or_default() == query
        } else {
            self.contains_path(path)
        }
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// Navigation over the append-only Project archive, without copying message bodies.
/// Each edge counts visible resources, so hiding one leaf only prunes empty ancestors.
#[derive(Default)]
pub struct SiteTree {
    branches: HashMap<SiteKey, BTreeMap<SiteKey, usize>>,
    flat: HashMap<String, BTreeMap<SiteKey, usize>>,
    len: usize,
}

impl SiteTree {
    pub fn len(&self) -> usize {
        self.len
    }

    /// Latest visible archive IDs, independent of the Contents search.
    pub fn captures(&self) -> impl Iterator<Item = usize> + '_ {
        self.flat.values().flat_map(|items| items.values().copied())
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return direct children in display order, not all descendant transactions.
    pub fn children(&self, parent: &SiteKey, flat: bool) -> impl Iterator<Item = &SiteKey> {
        let children = if flat && parent.is_host() {
            self.flat.get(&parent.origin)
        } else {
            self.branches.get(parent)
        };
        children.into_iter().flat_map(BTreeMap::keys)
    }

    /// Return direct children paired with their descendant resource count (O(1) from stored edge counts).
    pub fn children_with_counts(
        &self,
        parent: &SiteKey,
        flat: bool,
    ) -> impl Iterator<Item = (&SiteKey, usize)> {
        let children = if flat && parent.is_host() {
            self.flat.get(&parent.origin)
        } else {
            self.branches.get(parent)
        };
        let is_flat_host = flat && parent.is_host();
        children.into_iter().flat_map(move |map| {
            map.iter()
                .map(move |(key, &value)| (key, if is_flat_host { 1 } else { value }))
        })
    }

    /// Total unique resources under a host node (or across all sites for the root key).
    pub fn host_count(&self, origin: &str) -> usize {
        if origin.is_empty() {
            self.len
        } else {
            self.flat.get(origin).map_or(0, BTreeMap::len)
        }
    }

    /// Replace the current capture ID, or remove the resource when filtered out.
    pub fn update(&mut self, resource: &SiteKey, capture: Option<usize>) -> Option<usize> {
        let (_, query) = resource.variant.as_ref()?;
        let host = SiteKey::host(resource.origin.clone());
        let old = if let Some(id) = capture {
            let flat = self.flat.entry(host.origin.clone()).or_default();
            if let Some(previous) = flat.insert(resource.clone(), id) {
                return Some(previous);
            }
            self.len += 1;
            None
        } else {
            let flat = self.flat.get_mut(&host.origin)?;
            let old = flat.remove(resource)?;
            if flat.is_empty() {
                self.flat.remove(&host.origin);
            }
            self.len -= 1;
            Some(old)
        };
        let add = capture.is_some();
        self.edge(&SiteKey::default(), &host, add);
        let mut parent = host;
        let mut tail = resource.path.as_str();
        for depth in 1..=MAX_DEPTH {
            let Some(part) = tail.strip_prefix('/').filter(|p| !p.is_empty()) else {
                break;
            };
            let end = if depth == MAX_DEPTH {
                part.len()
            } else {
                part.find('/').unwrap_or(part.len())
            };
            tail = &part[end..];
            let folder = SiteKey {
                origin: resource.origin.clone(),
                path: resource.path[..resource.path.len() - tail.len()].into(),
                variant: None,
            };
            self.edge(&parent, &folder, add);
            parent = folder;
        }
        if query.is_some() {
            self.edge(&parent, resource, add);
        }
        old
    }

    fn edge(&mut self, parent: &SiteKey, child: &SiteKey, add: bool) {
        if add {
            let children = self.branches.entry(parent.clone()).or_default();
            *children.entry(child.clone()).or_default() += 1;
        } else if let Some(children) = self.branches.get_mut(parent)
            && let Some(count) = children.get_mut(child)
        {
            *count -= 1;
            if *count == 0 {
                children.remove(child);
            }
            if children.is_empty() {
                self.branches.remove(parent);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NodeId(pub usize);

#[derive(Default)]
pub struct OrderedChildren {
    keys: Vec<String>,
    map: HashMap<String, NodeId>,
}

impl OrderedChildren {
    pub fn get(&self, key: &str) -> Option<NodeId> {
        self.map.get(key).copied()
    }

    pub fn values(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.keys.iter().filter_map(|k| self.map.get(k).copied())
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn insert(&mut self, key: String, id: NodeId) {
        if !self.map.contains_key(&key) {
            self.keys.push(key.clone());
        }
        self.map.insert(key, id);
    }

    pub fn remove_id(&mut self, target: NodeId) {
        self.keys.retain(|k| self.map.get(k) != Some(&target));
        self.map.retain(|_, &mut v| v != target);
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.map.clear();
    }
}

pub struct SiteNode {
    pub id: NodeId,
    pub label: String,
    pub is_host: bool,
    pub service: Option<HttpService>,
    pub path: String,
    pub entry: Option<Entry>,
    pub children: OrderedChildren,
    entry_keys: Vec<String>,
    entry_map: HashMap<String, Entry>,
}

impl SiteNode {
    fn new(id: NodeId, label: impl Into<String>, is_host: bool) -> Self {
        Self {
            id,
            label: label.into(),
            is_host,
            service: None,
            path: String::new(),
            entry: None,
            children: OrderedChildren::default(),
            entry_keys: Vec::new(),
            entry_map: HashMap::new(),
        }
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entry_keys
            .iter()
            .filter_map(|k| self.entry_map.get(k).cloned())
            .collect()
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entry_map.contains_key(key)
    }

    fn put(&mut self, key: String, entry: Entry) -> Option<Entry> {
        if !self.entry_map.contains_key(&key) {
            self.entry_keys.push(key.clone());
        }
        self.entry_map.insert(key, entry)
    }

    fn remove_entry_if_same(&mut self, key: &str, entry: &Entry) {
        if self
            .entry_map
            .get(key)
            .is_some_and(|existing| Arc::ptr_eq(existing, entry))
        {
            self.entry_map.remove(key);
            self.entry_keys.retain(|k| k != key);
        }
        if self
            .entry
            .as_ref()
            .is_some_and(|rep| Arc::ptr_eq(rep, entry))
        {
            self.entry = None;
        }
    }
}

pub struct SiteMap {
    nodes: Vec<SiteNode>,
    linked: HashSet<*const std::sync::Mutex<LogEntry>>,
}

// SAFETY: pointer keys in `linked` are never dereferenced across threads and are only compared by address under `SiteMap` ownership.
unsafe impl Send for SiteMap {}
unsafe impl Sync for SiteMap {}

impl Default for SiteMap {
    fn default() -> Self {
        Self::new()
    }
}

impl SiteMap {
    pub fn new() -> Self {
        Self {
            nodes: vec![SiteNode::new(NodeId(0), "", false)],
            linked: HashSet::new(),
        }
    }

    pub const fn root(&self) -> NodeId {
        NodeId(0)
    }

    pub fn node(&self, id: NodeId) -> Option<&SiteNode> {
        self.nodes.get(id.0)
    }

    pub fn is_linked(&self, entry: &Entry) -> bool {
        self.linked.contains(&Arc::as_ptr(entry))
    }

    pub fn add_linked(&mut self, entry: Entry) -> bool {
        let Ok(guard) = lock_entry(&entry) else {
            return false;
        };
        if !guard.has_request() {
            return false;
        }
        let host_key = guard.meta.service.url();
        let entry_key = entry_map_key(&guard);
        drop(guard);

        if let Some(host_id) = self.nodes[0].children.get(&host_key)
            && let Some(host) = self.nodes.get(host_id.0)
            && host.contains_key(&entry_key)
        {
            return false;
        }
        self.linked.insert(Arc::as_ptr(&entry));
        self.add(entry);
        true
    }

    pub fn add(&mut self, entry: Entry) {
        let Ok(guard) = lock_entry(&entry) else {
            return;
        };
        if !guard.has_request() || guard.meta.off_site_map {
            return;
        }
        let service = guard.meta.service.clone();
        let host_key = service.url();
        let req_path = guard.request_info().path.clone();
        let req_query = guard.request_info().query.clone();
        let req_method = guard.request_info().method.clone();
        let key = entry_map_key(&guard);
        drop(guard);

        let host_id = match self.nodes[0].children.get(&host_key) {
            Some(id) => id,
            None => {
                let id = NodeId(self.nodes.len());
                let mut node = SiteNode::new(id, &host_key, true);
                node.service = Some(service.clone());
                self.nodes.push(node);
                self.nodes[0].children.insert(host_key, id);
                id
            }
        };

        if let Some(prev) = self.nodes[host_id.0].put(key.clone(), entry.clone())
            && !Arc::ptr_eq(&prev, &entry)
        {
            self.linked.remove(&Arc::as_ptr(&prev));
        }

        let mut cur = host_id;
        let mut acc = String::new();
        for seg in path_segments(&req_path) {
            acc.push('/');
            acc.push_str(&seg);

            let child_id = match self.nodes[cur.0].children.get(&seg) {
                Some(id) => id,
                None => {
                    let id = NodeId(self.nodes.len());
                    let mut node = SiteNode::new(id, &seg, false);
                    node.service = Some(service.clone());
                    node.path = acc.clone();
                    self.nodes.push(node);
                    self.nodes[cur.0].children.insert(seg, id);
                    id
                }
            };
            self.nodes[child_id.0].put(key.clone(), entry.clone());
            cur = child_id;
        }
        self.nodes[cur.0].entry = Some(entry.clone());

        if !req_query.is_empty() {
            let leaf_path = self.nodes[cur.0].path.clone();
            let ckey = format!("?{req_method} {req_query}");
            let pchild = match self.nodes[cur.0].children.get(&ckey) {
                Some(id) => id,
                None => {
                    let id = NodeId(self.nodes.len());
                    let mut node = SiteNode::new(id, format!("?{req_query}"), false);
                    node.service = Some(service);
                    node.path = leaf_path;
                    self.nodes.push(node);
                    self.nodes[cur.0].children.insert(ckey, id);
                    id
                }
            };
            self.nodes[pchild.0].put(key, entry.clone());
            self.nodes[pchild.0].entry = Some(entry);
        }
    }

    pub fn remove(&mut self, target: NodeId) -> bool {
        if target == self.root() || target.0 >= self.nodes.len() {
            return false;
        }
        let mut above = Vec::new();
        if !self.find_path(self.root(), target, &mut above) {
            return false;
        }
        let mut gone = self.nodes[target.0].entries();
        if let Some(rep) = &self.nodes[target.0].entry {
            gone.push(rep.clone());
        }
        if let Some(&parent) = above.last() {
            self.nodes[parent.0].children.remove_id(target);
        }
        for anc in above {
            for entry in &gone {
                if let Ok(g) = lock_entry(entry) {
                    let key = entry_map_key(&g);
                    drop(g);
                    self.nodes[anc.0].remove_entry_if_same(&key, entry);
                }
            }
        }
        for entry in &gone {
            self.linked.remove(&Arc::as_ptr(entry));
        }
        true
    }

    pub fn node_of(&self, entry: &Entry) -> Option<NodeId> {
        let Ok(guard) = lock_entry(entry) else {
            return None;
        };
        let host_key = guard.meta.service.url();
        let req_path = guard.request_info().path.clone();
        let req_query = guard.request_info().query.clone();
        let req_method = guard.request_info().method.clone();
        drop(guard);

        let mut cur = self.nodes[0].children.get(&host_key)?;
        for seg in path_segments(&req_path) {
            cur = self.nodes[cur.0].children.get(&seg)?;
        }
        if !req_query.is_empty() {
            let qkey = format!("?{req_method} {req_query}");
            cur = self.nodes[cur.0].children.get(&qkey)?;
        }
        Some(cur)
    }

    pub fn clear(&mut self) {
        self.nodes.truncate(1);
        self.nodes[0].children.clear();
        self.nodes[0].entry = None;
        self.nodes[0].entry_keys.clear();
        self.nodes[0].entry_map.clear();
        self.linked.clear();
    }

    fn find_path(&self, from: NodeId, target: NodeId, above: &mut Vec<NodeId>) -> bool {
        above.push(from);
        let children: Vec<NodeId> = self.nodes[from.0].children.values().collect();
        for child in children {
            if child == target || self.find_path(child, target, above) {
                return true;
            }
        }
        above.pop();
        false
    }
}

// Insertion and lookup must agree on the final folded segment.
fn path_segments(path: &str) -> impl Iterator<Item = String> + '_ {
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    (1..=MAX_DEPTH).map_while(move |depth| {
        let mut segment = parts.next()?.to_owned();
        if depth == MAX_DEPTH {
            for rest in parts.by_ref() {
                segment.push('/');
                segment.push_str(rest);
            }
        }
        Some(segment)
    })
}

pub fn entry_map_key(entry: &LogEntry) -> String {
    format!("{} {}", entry.request_info().method, entry.path_and_query())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::http_message::HttpMessage;

    #[test]
    fn deep_link_resolves_to_its_folded_query_leaf() {
        let path = "/a".repeat(100_000);
        let request = HttpMessage::new(
            format!("GET {path}?p=1 HTTP/1.1\r\nHost: deep.test\r\n\r\n").into_bytes(),
        );
        let entry = Arc::new(std::sync::Mutex::new(LogEntry::new(
            "proxy",
            HttpService::new("deep.test", 443, true),
            Some(request),
        )));
        let mut map = SiteMap::new();
        assert!(map.add_linked(entry.clone()));
        let leaf = map.node(map.node_of(&entry).unwrap()).unwrap();
        assert_eq!(leaf.label, "?p=1");
        assert_eq!(leaf.path, path);
        assert_eq!(map.nodes.len(), MAX_DEPTH + 3);
    }
}
