//! Keep one active table index. An append only scans the unseen suffix.
use super::table::{Rank, Sorting};
use super::{App, HistoryFilter, M, Project, Tab, Task, filter::ProxyHistory};
use kibo::core::scope::Scope;
use kibo::target::passive_crawl::ReferenceMap;
use kibo::target::site_map::{SiteKey as Node, SiteTree};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

const ROWS: usize = 128;
const BYTES: usize = 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct Key {
    tab: Tab,
    query: String,
    scope: Scope,
    scope_only: bool,
    filters: HistoryFilter,
    proxy: ProxyHistory,
    sorting: Sorting,
    nodes: Vec<Node>,
    references: bool,
}

impl Key {
    fn current(&self, app: &App) -> bool {
        self.tab == app.tab
            && (self.tab != Tab::Target
                || (self.nodes == app.traffic.tree.selected
                    && self.references == app.traffic.tree.references))
            && self.query == app.search
            && self.sorting == app.traffic.order[app.tab as usize].sorting()
            && self.scope.rules() == app.project.scope.rules()
            && self.scope_only == app.traffic.scope_only
            && self.filters == app.traffic.filters
            && self.proxy == app.traffic.proxy_history
    }

    fn same_as(&self, other: &Self) -> bool {
        self.tab == other.tab
            && (self.tab != Tab::Target
                || (self.nodes == other.nodes && self.references == other.references))
            && self.query == other.query
            && self.sorting == other.sorting
            && self.scope.rules() == other.scope.rules()
            && self.scope_only == other.scope_only
            && self.filters == other.filters
            && self.proxy == other.proxy
    }

    fn uses_notes(&self) -> bool {
        self.sorting.uses_annotation()
            || self.filters.notes_only
            || self.proxy.filter.notes_only
            || self.proxy.script_mode
            || !self.query.trim().is_empty()
    }
}

struct SavedIndex {
    key: Key,
    end: usize,
    rows: BTreeSet<(Rank, Reverse<usize>)>,
    row_ranks: HashMap<usize, Rank>,
    navigation: SiteTree,
    navigation_end: usize,
    locations: HashMap<String, Vec<usize>>,
    references: ReferenceMap,
    latest: HashMap<Node, (usize, Rank)>,
}

#[derive(Default)]
pub(crate) struct Index {
    key: Option<Key>,
    pending: Option<u64>,
    end: usize,
    rows: BTreeSet<(Rank, Reverse<usize>)>,
    ordered: std::cell::OnceCell<Vec<usize>>,
    row_ranks: HashMap<usize, Rank>,
    pub(super) navigation: SiteTree,
    navigation_end: usize,
    // Preserve older exchanges for issue history, not just the latest Contents row.
    locations: HashMap<String, Vec<usize>>,
    references: ReferenceMap,
    latest: HashMap<Node, (usize, Rank)>,
    failed: bool,
    // Per-tab warm cache so switching between Logger, HTTP history, and Target
    // resumes incrementally from the last indexed offset instead of rebuilding from 0.
    saved: HashMap<usize, SavedIndex>,
}

fn matches_indexed_entry(index: usize, project: &Project, key: &Key) -> bool {
    let Some(entry) = project.entries.get(index) else {
        return false;
    };
    if !key.nodes.is_empty() && !key.nodes.iter().any(|node| node.matches(entry)) {
        return false;
    }
    match key.tab {
        Tab::Proxy => project.proxy_entry_matches(entry, &key.query, &key.proxy),
        _ => project.history_entry_matches(entry, &key.query, false, key.scope_only, &key.filters),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Batch {
    pub(crate) start: usize,
    end: usize,
    rows: Vec<(usize, Rank)>,
    tree: Vec<usize>,
    resources: Vec<Node>,
    locations: HashMap<String, Vec<usize>>,
    references: Option<Box<ReferenceMap>>,
}

impl Batch {
    fn build(start: usize, project: &Project, key: &Key) -> Self {
        // Inspect every matching source, not just the latest response per URL.
        // The same worker snapshot provides request evidence even for hidden rows.
        let references = key.references.then(|| {
            let mut map = Box::<ReferenceMap>::default();
            let scope = key.scope_only.then_some(&project.scope);
            for (i, entry) in project.entries.iter().enumerate() {
                map.observe(
                    start + i,
                    entry,
                    matches_indexed_entry(i, project, key),
                    scope,
                );
            }
            map
        });
        let mut resources = Vec::new();
        let mut locations = HashMap::<String, Vec<usize>>::new();
        let mut tree = Vec::new();
        let rows = match key.tab {
            Tab::Proxy => project.proxy_rows(&key.query, &key.proxy),
            Tab::Target => {
                // Replace previous versions even if the new entry is filtered out.
                resources = project.entries.iter().map(Node::resource).collect();
                for (i, entry) in project.entries.iter().enumerate() {
                    if (!key.nodes.is_empty() && !key.nodes.iter().any(|n| n.matches(entry)))
                        || (key.scope_only && !key.scope.contains(&entry.url))
                    {
                        continue;
                    }
                    let path = &entry.url[url::Position::BeforePath..url::Position::AfterQuery];
                    locations.entry(path.into()).or_default().push(start + i);
                }
                tree = project.filter_site_map("", key.scope_only, &key.filters);
                if key.query.is_empty() {
                    tree.clone()
                } else {
                    project.filter_site_map(&key.query, key.scope_only, &key.filters)
                }
            }
            _ => project.filter_history(&key.query, false, key.scope_only, &key.filters),
        };
        let rows = rows
            .into_iter()
            .filter(|&i| {
                key.nodes.is_empty()
                    || key
                        .nodes
                        .iter()
                        .any(|node| node.matches(&project.entries[i]))
            })
            .map(|i| (start + i, key.sorting.rank(start + i, &project.entries[i])))
            .collect();
        Self {
            start,
            end: start + project.entries.len(),
            rows,
            tree,
            resources,
            locations,
            references,
        }
    }
}

impl Index {
    pub(super) fn note_changed(&mut self) {
        self.saved.retain(|_, s| !s.key.uses_notes());
        if self.key.as_ref().is_some_and(Key::uses_notes) {
            self.key = None;
        }
    }

    pub(crate) fn frames_changed(&mut self) {
        self.saved
            .retain(|_, s| !(s.key.tab != Tab::Proxy && !s.key.query.is_empty()));
        if self
            .key
            .as_ref()
            .is_some_and(|k| k.tab != Tab::Proxy && !k.query.is_empty())
        {
            self.key = None;
        }
    }

    pub(super) fn progress(&self) -> Option<usize> {
        self.pending.map(|_| self.end)
    }

    pub(super) fn is_failed(&self) -> bool {
        self.failed
    }

    pub(super) fn remaining(&self, total: usize) -> bool {
        self.end < total && !self.failed
    }

    pub(crate) fn invalidate(&mut self) {
        // Leave the in-flight slot occupied until its result is discarded.
        self.key = None;
        self.saved.clear();
    }

    pub(super) fn scope_changed(&mut self) {
        // The tree is drawn directly, even while Contents awaits a new batch.
        // Never show nodes selected under the previous rules in that interval.
        self.saved.clear();
        if self.pending.is_some() {
            self.invalidate();
            self.navigation = SiteTree::default();
            self.navigation_end = 0;
        }
    }

    fn reset(&mut self, key: Key, len: usize) {
        let mut saved = std::mem::take(&mut self.saved);
        // Stash the previous tab's warm index when switching to another tab.
        if !self.failed
            && self.pending.is_none()
            && self.end > 0
            && self.end.max(self.navigation_end) <= len
            && let Some(prev_key) = self.key.as_ref()
            && prev_key.tab != key.tab
        {
            let prev_tab = prev_key.tab as usize;
            saved.insert(
                prev_tab,
                SavedIndex {
                    key: self.key.take().unwrap(),
                    end: self.end,
                    rows: std::mem::take(&mut self.rows),
                    row_ranks: std::mem::take(&mut self.row_ranks),
                    navigation: std::mem::take(&mut self.navigation),
                    navigation_end: self.navigation_end,
                    locations: std::mem::take(&mut self.locations),
                    references: std::mem::take(&mut self.references),
                    latest: std::mem::take(&mut self.latest),
                },
            );
        }
        // Restore a warm cache for the target tab when its filter/sort/scope still matches.
        if let Some(cached) = saved.remove(&(key.tab as usize))
            && cached.key.same_as(&key)
            && cached.end.max(cached.navigation_end) <= len
        {
            *self = Self {
                key: Some(cached.key),
                pending: None,
                end: cached.end,
                rows: cached.rows,
                ordered: std::cell::OnceCell::new(),
                row_ranks: cached.row_ranks,
                navigation: cached.navigation,
                navigation_end: cached.navigation_end,
                locations: cached.locations,
                references: cached.references,
                latest: cached.latest,
                failed: false,
                saved,
            };
            return;
        }
        // Contents searches, selections and sorting leave navigation unchanged.
        let preserve = key.tab == Tab::Target
            && self.navigation_end <= len
            && self.key.as_ref().is_some_and(|k| {
                k.tab == Tab::Target
                    && k.scope_only == key.scope_only
                    && k.filters == key.filters
                    && k.scope.rules() == key.scope.rules()
            });
        *self = Self {
            navigation: if preserve {
                std::mem::take(&mut self.navigation)
            } else {
                SiteTree::default()
            },
            navigation_end: if preserve { self.navigation_end } else { 0 },
            key: Some(key),
            saved,
            ..Self::default()
        };
    }

    pub(super) fn contents(&self) -> &[usize] {
        self.ordered
            .get_or_init(|| self.rows.iter().map(|(_, Reverse(i))| *i).collect())
    }

    pub(super) fn location_ids(&self, app: &App, path: &str) -> Result<&[usize], &'static str> {
        if !self.key.as_ref().is_some_and(|key| key.current(app)) {
            return Err("Waiting for site history…");
        }
        if self.failed {
            return Err("Could not read site history.");
        }
        if self.end != app.project.entries.len() {
            return Err("Waiting for site history…");
        }
        Ok(self.locations.get(path).map_or(&[], Vec::as_slice))
    }

    pub(super) fn references(&self, app: &App) -> Result<Option<&ReferenceMap>, &'static str> {
        if !self
            .key
            .as_ref()
            .is_some_and(|k| k.references && k.current(app))
        {
            return Ok(None);
        }
        if self.failed {
            return Err("Could not read passive references. Toggle References to retry.");
        }
        Ok(Some(&self.references))
    }

    pub(super) fn schedule_window(
        &mut self,
        source: &Project,
        nodes: &[Node],
        query: &str,
    ) -> Option<Task<M>> {
        if self.pending.is_some() {
            return None;
        }
        if !self.window_current(nodes, query) || self.end > source.entries.len() {
            self.reset(
                Key {
                    tab: Tab::Target,
                    nodes: nodes.to_vec(),
                    references: false,
                    query: query.into(),
                    scope: Scope::default(),
                    scope_only: false,
                    filters: HistoryFilter::default(),
                    proxy: ProxyHistory::default(),
                    sorting: super::table::Order::default().sorting(),
                },
                source.entries.len(),
            );
        }
        self.schedule(source)
    }

    pub(super) fn window_current(&self, nodes: &[Node], query: &str) -> bool {
        self.key
            .as_ref()
            .is_some_and(|k| k.query == query && k.nodes == nodes)
    }

    fn schedule(&mut self, source: &Project) -> Option<Task<M>> {
        let start = self.end;
        if start == source.entries.len() || self.failed || self.pending.is_some() {
            return None;
        }
        let key = self.key.as_ref()?.clone();
        let mut project = Project::default();
        project.scope = key.scope.clone();
        let mut bytes = 0;
        for entry in source.entries[start..].iter().take(ROWS) {
            bytes += entry.request.len()
                + entry.response.len()
                + entry.original_request.as_ref().map_or(0, String::len)
                + entry.original_response.as_ref().map_or(0, String::len)
                + entry.frames.iter().map(|f| f.data.len()).sum::<usize>();
            if bytes > BYTES && !project.entries.is_empty() {
                break;
            }
            project.entries.push(entry.clone());
        }
        let token = NEXT.fetch_add(1, Ordering::Relaxed);
        self.pending = Some(token);
        Some(Task::perform(
            crate::workers::run(move || Batch::build(start, &project, &key)),
            move |result| M::HistoryBatch(token, result),
        ))
    }

    pub(super) fn finish_batch(
        &mut self,
        token: u64,
        result: Result<Batch, &'static str>,
        total: usize,
        current: bool,
    ) -> Result<bool, &'static str> {
        if self.pending != Some(token) {
            return Ok(false);
        }
        self.pending = None;
        if !current {
            return Ok(false);
        }
        match result {
            Ok(batch) if batch.start == self.end && batch.end <= total => {
                self.append(batch);
                Ok(true)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
            _ => {
                self.invalidate();
                Ok(false)
            }
        }
    }

    fn append(&mut self, batch: Batch) {
        self.ordered.take();
        for (path, ids) in batch.locations {
            self.locations.entry(path).or_default().extend(ids);
        }
        if let Some(references) = batch.references {
            self.references.append(*references);
        }
        if !batch.resources.is_empty() {
            let visible: HashSet<_> = batch.tree.into_iter().collect();
            let ranks: HashMap<_, _> = batch.rows.iter().map(|(i, rank)| (*i, rank)).collect();
            for (offset, resource) in batch.resources.into_iter().enumerate() {
                let id = batch.start + offset;
                if id >= self.navigation_end {
                    self.navigation
                        .update(&resource, visible.contains(&offset).then_some(id));
                }
                if let Some((old, rank)) = self.latest.remove(&resource) {
                    self.rows.remove(&(rank, Reverse(old)));
                }
                if let Some(&rank) = ranks.get(&id) {
                    self.latest.insert(resource, (id, rank.clone()));
                }
            }
            self.navigation_end = self.navigation_end.max(batch.end);
        }
        self.rows.extend(
            batch
                .rows
                .iter()
                .map(|(i, rank)| (rank.clone(), Reverse(*i))),
        );
        for (i, rank) in batch.rows {
            self.row_ranks.insert(i, rank);
        }
        self.end = batch.end;
    }

    /// Re-evaluates a single entry updated in place without cloning unrelated rows.
    pub(crate) fn update_row(&mut self, index: usize, project: &Project) {
        self.saved.retain(|_, cached| {
            if index >= cached.end {
                return true;
            }
            if cached.key.tab == Tab::Target {
                return false;
            }
            if let Some(old_rank) = cached.row_ranks.remove(&index) {
                cached.rows.remove(&(old_rank, Reverse(index)));
            }
            if matches_indexed_entry(index, project, &cached.key) {
                let rank = cached.key.sorting.rank(index, &project.entries[index]);
                cached.row_ranks.insert(index, rank.clone());
                cached.rows.insert((rank, Reverse(index)));
            }
            true
        });
        let Some(key) = &self.key else {
            return;
        };
        if key.tab == Tab::Target && self.pending.is_some() {
            // The worker may already hold an old URL or request-only snapshot.
            self.invalidate();
            return;
        }
        if index >= self.end {
            return;
        }
        if key.tab == Tab::Target {
            self.invalidate();
            return;
        }
        self.ordered.take();
        if let Some(old_rank) = self.row_ranks.remove(&index) {
            self.rows.remove(&(old_rank, Reverse(index)));
        }
        if matches_indexed_entry(index, project, key) {
            let rank = key.sorting.rank(index, &project.entries[index]);
            self.row_ranks.insert(index, rank.clone());
            self.rows.insert((rank, Reverse(index)));
        }
    }
}

impl App {
    pub(crate) fn index_active(&self) -> bool {
        let entries = &self.project.entries;
        (matches!(self.tab, Tab::Logger)
            || self.tab == Tab::Proxy && self.page() == 1
            || self.tab == Tab::Target && self.page() == 0)
            && ((self.tab == Tab::Target && self.traffic.tree.references)
                || entries.len() > ROWS
                || entries
                    .iter()
                    .map(|e| e.request.len() + e.response.len())
                    .sum::<usize>()
                    > BYTES)
    }

    pub(super) fn history_complete(&self) -> bool {
        let index = &self.traffic.index;
        !self.index_active()
            || (index.end == self.project.entries.len()
                && index.key.as_ref().is_some_and(|k| k.current(self)))
    }

    fn current_history_index(&self) -> Option<&Index> {
        let index = &self.traffic.index;
        (index.end <= self.project.entries.len()
            && index.key.as_ref().is_some_and(|key| key.current(self)))
        .then_some(index)
    }

    // The filter caption and rows must describe the same completed batch.
    // Rows waiting on a worker have not been hidden by the filter.
    pub(super) fn proxy_table_total(&self) -> usize {
        if self.tab != Tab::Proxy || self.page() != 1 || !self.index_active() {
            return self.project.entries.len();
        }
        self.current_history_index().map_or(0, |index| index.end)
    }

    pub(super) fn indexed_history(&self) -> Option<&[usize]> {
        if let Some(index) = self.current_history_index()
            && (index.end == self.project.entries.len() || self.index_active())
        {
            return Some(index.contents());
        }
        self.index_active().then_some(&[])
    }

    pub(crate) fn try_schedule_history_batch(&mut self) -> Option<Task<M>> {
        let background = self.index_active();
        // Preserve the visible prefix when a new row takes the table over
        // either worker threshold. Otherwise the first pending frame is empty.
        let keep_prefix = matches!((self.tab, self.page()), (Tab::Target, 0) | (Tab::Proxy, 1));
        if (!background && !keep_prefix) || self.projects.backup.exiting {
            return None;
        }
        let index = &self.traffic.index;
        if index.pending.is_some() {
            return None;
        }
        if index.end.max(index.navigation_end) > self.project.entries.len()
            || !index.key.as_ref().is_some_and(|k| k.current(self))
        {
            self.traffic.index.reset(
                Key {
                    tab: self.tab,
                    references: self.tab == Tab::Target && self.traffic.tree.references,
                    nodes: if self.tab == Tab::Target {
                        self.traffic.tree.selected.clone()
                    } else {
                        Vec::new()
                    },
                    query: self.search.clone(),
                    scope: self.project.scope.clone(),
                    scope_only: self.traffic.scope_only,
                    filters: self.traffic.filters.clone(),
                    proxy: self.traffic.proxy_history.clone(),
                    sorting: self.traffic.order[self.tab as usize].sorting(),
                },
                self.project.entries.len(),
            );
        }
        let index = &mut self.traffic.index;
        if !background {
            let start = index.end;
            if start < self.project.entries.len() {
                let key = index.key.as_ref()?;
                let batch = if start == 0 {
                    Batch::build(0, &self.project, key)
                } else {
                    let suffix = Project {
                        scope: self.project.scope.clone(),
                        entries: self.project.entries[start..].to_vec(),
                        ..Default::default()
                    };
                    Batch::build(start, &suffix, key)
                };
                index.append(batch);
            }
            return None;
        }
        index.schedule(&self.project)
    }

    pub(crate) fn accept_history_batch(
        &mut self,
        id: u64,
        result: Result<Batch, &'static str>,
    ) -> Task<M> {
        let current = self.index_active()
            && self
                .traffic
                .index
                .key
                .as_ref()
                .is_some_and(|k| k.current(self));
        match self
            .traffic
            .index
            .finish_batch(id, result, self.project.entries.len(), current)
        {
            Ok(true) => {
                self.keep_selection_visible();
                let sync = if self.history_complete() || self.traffic.selected.is_none() {
                    self.sync_panes()
                } else {
                    Task::none()
                };
                return Task::batch([self.reveal_logger_row(), sync]);
            }
            Err(error) => self.status = error.into(),
            Ok(false) => {}
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::finish;

    #[test]
    fn proxy_history_keeps_visible_rows_while_the_first_worker_is_pending() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(ROWS, app.project.entries[1].clone());
        finish(&mut app, M::Go(Tab::Proxy, 1));
        finish(&mut app, M::Traffic(super::super::Event::Select(2)));
        let before = app.filtered();
        assert_eq!(before.len(), ROWS);

        app.project.entries.push(app.project.entries[1].clone());
        let _task = app.update(M::Ignore);
        assert!(app.traffic.index.pending.is_some());
        assert_eq!(app.filtered().len(), before.len());
        assert_eq!(app.filtered(), before);
        assert_eq!(app.message_selection(), Some(2));
    }

    #[test]
    fn proxy_history_keeps_selection_when_an_append_crosses_the_byte_limit() {
        let mut app = crate::traffic::tests::sample();
        finish(&mut app, M::Go(Tab::Proxy, 1));
        finish(&mut app, M::Traffic(super::super::Event::Select(2)));
        let before = app.filtered();
        let mut extra = app.project.entries[1].clone();
        extra.response = "x".repeat(BYTES);
        app.project.entries.push(extra);
        assert!(app.index_active());
        assert_eq!(app.filtered(), before);
        assert_eq!(finish(&mut app, M::Ignore), [before.len()]);
        assert_eq!(app.filtered().len(), before.len() + 1);
        assert_eq!(app.message_selection(), Some(2));
    }

    #[test]
    fn crossing_worker_threshold_keeps_the_existing_capture_prefix() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(ROWS, app.project.entries[1].clone());
        assert!(finish(&mut app, M::Traffic(super::super::Event::Select(2))).is_empty());
        let mut other = app.project.entries[1].clone();
        other.url.set_path("/b/new");
        app.project.entries.push(other);
        assert_eq!(finish(&mut app, M::Ignore), [ROWS]);
        assert_eq!(app.message_selection(), Some(2));
        assert_eq!(
            app.filtered(),
            app.project
                .filter_site_map("", false, &HistoryFilter::default())
        );
    }

    #[test]
    fn site_batch_updates_only_the_new_branch_and_prunes_hidden_replacements() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        finish(&mut app, M::Traffic(super::super::Event::Hide404(true)));
        let a = Node::host("https://docs.invalid".into());
        let nav = &app.traffic.index.navigation;
        let branch = nav
            .children(&a, false)
            .find(|n| n.path == "/a")
            .unwrap()
            .clone();
        let original = nav.children(&branch, false).next().unwrap() as *const Node;
        let mut next = app.project.entries[1].clone();
        next.url.set_path("/b/new");
        app.project.entries.push(next.clone());
        assert_eq!(finish(&mut app, M::Ignore), [260]);
        let nav = &app.traffic.index.navigation;
        assert!(nav.children(&a, false).any(|n| n.path == "/b"));
        assert!(std::ptr::eq(
            original,
            nav.children(&branch, false).next().unwrap()
        ));
        next.status = 404;
        app.project.entries.push(next);
        assert_eq!(finish(&mut app, M::Ignore), [261]);
        let nav = &app.traffic.index.navigation;
        assert!(!nav.children(&a, false).any(|n| n.path == "/b"));
        assert!(!nav.children(&a, true).any(|n| n.path == "/b/new"));
    }

    #[test]
    fn incremental_target_hides_replaced_results_and_preserves_tree() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(260, app.project.entries[1].clone());
        app.project.entries[259].response = "needle".into();
        app.search = "needle".into();
        assert_eq!(finish(&mut app, M::Ignore), [0, 128, 256]);
        assert_eq!(app.filtered(), [259]);
        app.project.entries.push(app.project.entries[1].clone());
        assert_eq!(finish(&mut app, M::Ignore), [260]);
        assert!(app.filtered().is_empty());
        let mut ids: Vec<_> = app.traffic.index.navigation.captures().collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(
            ids,
            app.project
                .filter_site_map("", false, &HistoryFilter::default())
        );
        assert!(finish(&mut app, M::Ignore).is_empty());
    }

    #[test]
    fn incremental_history_matches_full_sort_and_rejects_obsolete_results() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(2048, app.project.entries[1].clone());
        for tab in [Tab::Logger, Tab::Proxy] {
            app.tab = tab;
            app.pages[tab as usize] = usize::from(tab == Tab::Proxy);
            app.traffic.order[tab as usize].select(crate::traffic::Field::Status);
            let mut expected = if tab == Tab::Logger {
                app.project
                    .filter_history("", false, false, &app.traffic.filters)
            } else {
                app.project.proxy_rows("", &app.traffic.proxy_history)
            };
            app.traffic.order[tab as usize].sort(&mut expected, &app.project.entries);
            let started = std::time::Instant::now();
            assert_eq!(finish(&mut app, M::Ignore).len(), 16);
            assert_eq!(app.filtered(), expected);
            let full = started.elapsed();
            app.project.entries.push(app.project.entries[1].clone());
            let started = std::time::Instant::now();
            assert_eq!(finish(&mut app, M::Ignore), [2048]);
            assert_eq!(app.filtered().len(), 2049);
            eprintln!(
                "{tab:?} (2048 rows) {full:?}, one append {:?}",
                started.elapsed()
            );
            app.project.entries.pop();
        }
        app.search = "other".into();
        let _task = app.update(M::Ignore);
        let token = app.traffic.index.pending.unwrap();
        app.search = "docs.invalid".into();
        let stale = Batch {
            start: 0,
            end: 2048,
            rows: vec![],
            tree: vec![],
            resources: vec![],
            locations: HashMap::new(),
            references: None,
        };
        assert_eq!(
            finish(&mut app, M::HistoryBatch(token, Ok(stale))).len(),
            16
        );
        assert_eq!(app.filtered().len(), 2048);
    }

    #[test]
    fn updating_indexed_row_refreshes_filter_and_sort_without_duplicate() {
        let mut app = crate::traffic::tests::sample();
        app.project
            .entries
            .resize(200, app.project.entries[1].clone());
        let mut waiting = app.project.entries[1].clone();
        waiting.transaction_id = Some("indexed-L".into());
        waiting.tool = Some("Proxy".into());
        waiting.status = 0;
        waiting.response.clear();
        waiting.duration_ms = None;
        let idx = app.upsert_history_entry(waiting).index();

        app.go(Tab::Logger, 0);
        // Status 2xx excludes waiting (status 0) initially.
        assert_eq!(
            finish(&mut app, M::Traffic(super::super::Event::Status(3))).len(),
            2
        );
        assert!(!app.filtered().contains(&idx));

        let mut done = app.project.entries[idx].clone();
        done.status = 200;
        done.response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into();
        done.duration_ms = Some(7.5);
        assert_eq!(
            app.upsert_history_entry(done),
            kibo::EntryUpsert::Updated(idx)
        );

        let visible = app.filtered();
        assert_eq!(visible.iter().filter(|&&row| row == idx).count(), 1);
        assert_eq!(app.project.entries.len(), 201);
    }

    #[test]
    fn switching_between_proxy_and_logger_reuses_cached_index_without_resetting_to_zero() {
        let mut app = crate::traffic::tests::sample();
        let total = ROWS + 20;
        app.project
            .entries
            .resize(total, app.project.entries[1].clone());

        assert_eq!(finish(&mut app, M::Go(Tab::Proxy, 1)), [0, ROWS]);
        assert_eq!(app.filtered().len(), total);

        assert_eq!(finish(&mut app, M::Go(Tab::Logger, 0)), [0, ROWS]);
        assert_eq!(app.filtered().len(), total);

        // Returning to Proxy HTTP history restores the warm cache with zero full rebuild.
        assert!(finish(&mut app, M::Go(Tab::Proxy, 1)).is_empty());
        assert_eq!(app.filtered().len(), total);

        // Appending one entry only indexes the new suffix instead of starting from 0.
        app.project.entries.push(app.project.entries[1].clone());
        assert_eq!(finish(&mut app, M::Ignore), [total]);
        assert_eq!(app.filtered().len(), total + 1);
    }
}
