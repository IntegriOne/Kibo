//! Read-only page and activity viewer from dashboard.CrawlGraph.
//! The caller supplies finished frames and local exchange records.
use super::page_image::{ColorImage, PageImage, fit_size, valid_pixels};
use crate::core::log_entry::LogEntry;
use chrono::{DateTime, Local};
use std::{collections::HashSet, sync::Arc};

pub const HOLD_MS: u64 = 1500;
pub const GRACE_MS: u64 = 5000;
pub const HISTORY: usize = 1000;

pub fn held(shown: &str, next: &str, shown_at: u64, now: u64) -> bool {
    shown == next || now.saturating_sub(shown_at) >= HOLD_MS
}

/// Task and normalized site origin (`None` = all sites) scoping crawl graph updates.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TargetKey {
    pub task: u64,
    pub site: Option<String>,
}

impl TargetKey {
    pub fn new(task: u64, site: Option<&str>) -> Self {
        let site = site
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(crate::core::rule_progress::site);
        Self { task, site }
    }
}

#[derive(Clone)]
pub struct Page {
    pub image: Arc<ColorImage>,
    pub fitted: Option<Arc<ColorImage>>,
    pub css_width: usize,
    pub url: String,
    pub title: String,
    pub pages: usize,
}

impl Page {
    pub fn display_title(&self) -> &str {
        match self.title.trim() {
            "" => "(untitled page)",
            s => s,
        }
    }

    pub fn browsers_label(&self) -> String {
        if self.pages == 1 {
            "1 browser open".into()
        } else {
            format!("{} browsers open", self.pages)
        }
    }
}

/// Sortable columns of the local request history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatestColumn {
    Number,
    Time,
    Method,
    Address,
    Status,
    Session,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum LatestKey {
    Number(u32),
    Time(std::time::SystemTime),
    Text(String),
    Status(Option<u16>),
}

#[derive(Default)]
pub struct LatestModel {
    entries: Vec<Arc<LogEntry>>,
    session: HashSet<String>,
}

impl LatestModel {
    pub const HEADERS: [&'static str; 6] = ["#", "Time", "Method", "Address", "Status", "Session"];

    pub fn set(&mut self, mut newest_first: Vec<Arc<LogEntry>>, session: HashSet<String>) -> bool {
        newest_first.truncate(HISTORY);
        if self.entries.len() == newest_first.len()
            && self.session == session
            && self
                .entries
                .iter()
                .zip(&newest_first)
                .all(|(a, b)| Arc::ptr_eq(a, b))
        {
            return false;
        }
        self.entries = newest_first;
        self.session = session;
        true
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inspect the entry at an original row index. Indices expire on replacement.
    pub fn entry(&self, index: usize) -> Option<&Arc<LogEntry>> {
        self.entries.get(index)
    }

    /// Return original row indices matching a case-insensitive search of the displayed cells.
    /// The sort flag is ascending. Unsorted rows and ties retain input order.
    pub fn filtered_rows(&self, query: &str, sort: Option<(LatestColumn, bool)>) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        let mut rows: Vec<_> = (0..self.len())
            .filter(|&i| {
                query.is_empty()
                    || self.row(i).is_some_and(|cells| {
                        cells
                            .iter()
                            .any(|cell| cell.to_lowercase().contains(&query))
                    })
            })
            .collect();
        if let Some((column, ascending)) = sort {
            let key = |&i: &usize| {
                let entry = &self.entries[i];
                match column {
                    LatestColumn::Number => LatestKey::Number(entry.meta.number),
                    LatestColumn::Time => LatestKey::Time(entry.meta.time),
                    LatestColumn::Method => {
                        LatestKey::Text(entry.request_info().method.to_lowercase())
                    }
                    LatestColumn::Address => LatestKey::Text(Self::address(entry).to_lowercase()),
                    LatestColumn::Status => LatestKey::Status(
                        entry.has_response().then(|| entry.response_info().status),
                    ),
                    LatestColumn::Session => {
                        LatestKey::Text(self.session_cell(entry).to_lowercase())
                    }
                }
            };
            if ascending {
                rows.sort_by_cached_key(key);
            } else {
                rows.sort_by_cached_key(|i| std::cmp::Reverse(key(i)));
            }
        }
        rows
    }

    fn address(entry: &LogEntry) -> String {
        if entry.has_request() {
            format!(
                "{}{}",
                entry.meta.service.url(),
                entry.request_info().target
            )
        } else {
            String::new()
        }
    }

    fn session_cell(&self, e: &LogEntry) -> &'static str {
        if self.session.is_empty() {
            ""
        } else {
            match e.request() {
                Ok(Some(message)) => {
                    if self
                        .session
                        .iter()
                        .any(|name| message.header(name).is_some())
                    {
                        "Sent"
                    } else {
                        "Not sent"
                    }
                }
                _ => "",
            }
        }
    }

    pub fn row(&self, index: usize) -> Option<[String; 6]> {
        let e = self.entry(index)?;
        Some([
            e.meta.number.to_string(),
            if e.meta.time == std::time::UNIX_EPOCH {
                String::new()
            } else {
                DateTime::<Local>::from(e.meta.time)
                    .format("%H:%M:%S")
                    .to_string()
            },
            e.request_info().method.clone(),
            Self::address(e),
            if e.has_response() {
                e.response_info().status.to_string()
            } else {
                String::new()
            },
            self.session_cell(e).into(),
        ])
    }
}

#[derive(Default)]
pub struct Activity {
    pub stage: String,
    pub session: String,
    pub found: String,
    pub latest: LatestModel,
    pub sites: Vec<(String, Vec<String>)>,
}

impl Activity {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Face {
    Browser,
    Activity,
    Empty,
}

#[derive(Default)]
pub struct CrawlGraph {
    pub activity: Activity,
    has_activity: bool,
    chosen: Option<Face>,
    page: Option<Page>,
    key: Option<u64>,
    target: Option<TargetKey>,
    load_generation: u64,
    live_at: u64,
    shown_at: u64,
    settle: Option<u64>,
    scaler: PageImage,
}

impl CrawlGraph {
    /// Selects the active `(task, site)` view target, resetting stale state on change.
    pub fn select_target(&mut self, task: Option<u64>, site: Option<&str>) -> u64 {
        let next = task.map(|id| TargetKey::new(id, site));
        if self.target != next {
            self.target = next;
            self.load_generation = self.load_generation.wrapping_add(1);
            self.activity = Activity::default();
            self.has_activity = false;
            self.clear_page();
        }
        self.load_generation
    }

    pub fn target(&self) -> Option<&TargetKey> {
        self.target.as_ref()
    }

    pub fn load_generation(&self) -> u64 {
        self.load_generation
    }

    pub fn page_delay_ms(&self, url: &str, now: u64) -> u64 {
        if self.key.is_some() && self.page.as_ref().is_some_and(|page| page.url != url) {
            HOLD_MS.saturating_sub(now.saturating_sub(self.shown_at))
        } else {
            0
        }
    }

    pub fn begin_page_load(&mut self) -> u64 {
        self.load_generation = self.load_generation.wrapping_add(1);
        self.load_generation
    }

    pub fn matches_target(&self, task: u64, site: Option<&str>) -> bool {
        self.target
            .as_ref()
            .is_some_and(|active| *active == TargetKey::new(task, site))
    }

    pub fn set_activity(
        &mut self,
        stage: String,
        session: String,
        found: String,
        entries: Vec<Arc<LogEntry>>,
        headers: HashSet<String>,
    ) {
        self.activity.stage = stage;
        self.activity.session = session;
        self.activity.found = found;
        self.activity.latest.set(entries, headers);
        self.has_activity = true;
    }

    pub fn set_activity_for(
        &mut self,
        task: u64,
        site: Option<&str>,
        stage: String,
        session: String,
        found: String,
        entries: Vec<Arc<LogEntry>>,
        headers: HashSet<String>,
    ) -> bool {
        if !self.matches_target(task, site) {
            return false;
        }
        self.set_activity(stage, session, found, entries, headers);
        true
    }

    pub fn set_sites(&mut self, sites: Vec<(String, Vec<String>)>) {
        if self.activity.sites != sites {
            self.activity.sites = sites;
        }
    }

    pub fn set_sites_for(
        &mut self,
        task: u64,
        site: Option<&str>,
        sites: Vec<(String, Vec<String>)>,
    ) -> bool {
        if !self.matches_target(task, site) {
            return false;
        }
        self.set_sites(sites);
        true
    }

    pub fn clear(&mut self) {
        self.has_activity = false;
    }

    pub fn has_activity(&self) -> bool {
        self.has_activity
    }

    pub fn choose_face(&mut self, face: Option<Face>) {
        self.chosen = face;
    }

    pub fn chosen_face(&self) -> Option<Face> {
        self.chosen
    }

    pub fn current_page(&self) -> Option<&Page> {
        self.page.as_ref()
    }

    /// Whether the current page data is saved rather than live.
    pub fn page_is_saved(&self) -> bool {
        self.page.is_some() && self.key.is_none()
    }

    /// Show a caller-provided saved page immediately, without live expiry.
    /// Invalid pixels leave the current page unchanged.
    pub fn set_saved_page(&mut self, page: Page) -> bool {
        if !valid_pixels(&page.image) {
            return false;
        }
        self.key = None;
        self.settle = None;
        self.replace_page(page);
        true
    }

    /// Shows a saved page only if `(task, site)` and optional `generation` still match.
    pub fn set_saved_page_for(
        &mut self,
        task: u64,
        site: Option<&str>,
        generation: Option<u64>,
        page: Page,
    ) -> bool {
        if !self.matches_target(task, site) || generation.is_some_and(|g| g != self.load_generation)
        {
            return false;
        }
        self.set_saved_page(page)
    }

    pub fn scaled_page(&mut self, room: usize, scale: f64) -> Option<Arc<ColorImage>> {
        let page = self.page.as_ref()?;
        let size = fit_size(page.image.size, page.css_width, room, scale);
        let [w, h] = size;
        if w == 0 || h == 0 {
            return None;
        }
        page.fitted
            .clone()
            .filter(|p| p.size == size && w.checked_mul(h) == Some(p.pixels.len()))
            .or_else(|| self.scaler.scaled(&page.image, size))
    }

    pub fn face(&self) -> Face {
        if self.has_activity
            && self.chosen.unwrap_or(if self.page.is_some() {
                Face::Browser
            } else {
                Face::Activity
            }) == Face::Activity
        {
            Face::Activity
        } else if self.page.is_some() {
            Face::Browser
        } else {
            Face::Empty
        }
    }

    /// Time stamps use one monotonic millisecond clock, including calls to tick/show.
    pub fn set_page(&mut self, key: u64, page: Page, now: u64) -> bool {
        if !valid_pixels(&page.image)
            || self
                .target
                .as_ref()
                .is_some_and(|active| active.task != key)
        {
            return false;
        }
        let fresh = self.key != Some(key) || self.page.is_none();
        self.key = Some(key);
        self.live_at = now;
        self.settle = None;
        if let Some(old) = &self.page
            && !fresh
            && !held(&old.url, &page.url, self.shown_at, now)
        {
            return false;
        }
        if fresh || self.page.as_ref().is_none_or(|old| old.url != page.url) {
            self.shown_at = now;
        }
        self.replace_page(page);
        true
    }

    /// Shows a live page only if `(task, site)` and optional `generation` still match.
    pub fn set_page_for(
        &mut self,
        task: u64,
        site: Option<&str>,
        generation: Option<u64>,
        page: Page,
        now: u64,
    ) -> bool {
        if !self.matches_target(task, site) || generation.is_some_and(|g| g != self.load_generation)
        {
            return false;
        }
        self.set_page(task, page, now)
    }

    fn replace_page(&mut self, page: Page) {
        self.page = Some(page);
    }

    pub fn still_live(&mut self, key: u64, now: u64) {
        if self
            .target
            .as_ref()
            .is_some_and(|active| active.task != key)
        {
            return;
        }
        if self.key == Some(key) {
            self.live_at = now;
            if self.settle.is_some() {
                self.settle = Some(now.saturating_add(GRACE_MS + 50));
            }
        }
    }

    pub fn still_live_for(&mut self, task: u64, site: Option<&str>, now: u64) -> bool {
        if !self.matches_target(task, site) {
            return false;
        }
        self.still_live(task, now);
        true
    }

    pub fn not_live(&mut self, key: u64, now: u64) {
        if self
            .target
            .as_ref()
            .is_some_and(|active| active.task != key)
        {
            return;
        }
        if self.page_is_saved() {
            return;
        }
        if self.key == Some(key) && now.saturating_sub(self.live_at) < GRACE_MS {
            self.settle = Some(self.live_at.saturating_add(GRACE_MS + 50));
            return;
        }
        self.clear_page();
    }

    pub fn not_live_for(&mut self, task: u64, site: Option<&str>, now: u64) -> bool {
        if !self.matches_target(task, site) {
            return false;
        }
        self.not_live(task, now);
        true
    }

    /// Remove any page immediately, resetting the face choice if a page was shown.
    pub fn clear_page(&mut self) {
        self.key = None;
        self.settle = None;
        if self.page.take().is_some() {
            self.chosen = None;
        }
    }

    /// Advance the 5-second grace timer; returns remaining settle ms when still waiting.
    pub fn tick(&mut self, now: u64) -> Option<u64> {
        let until = self.settle?;
        if now >= until {
            if let Some(key) = self.key {
                self.not_live(key, now);
            }
            None
        } else {
            Some(until - now)
        }
    }

    pub fn prepare(
        scaler: &mut PageImage,
        image: &Arc<ColorImage>,
        css_width: usize,
        room: usize,
        scale: f64,
    ) -> Option<Arc<ColorImage>> {
        scaler.scaled(image, fit_size(image.size, css_width, room, scale))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::page_image::Color32;

    fn sample_page(url: &str, title: &str, pages: usize) -> Page {
        Page {
            image: Arc::new(ColorImage {
                size: [4, 2],
                pixels: vec![Color32::WHITE; 8],
            }),
            fitted: None,
            css_width: 4,
            url: url.into(),
            title: title.into(),
            pages,
        }
    }

    #[test]
    fn saved_page_is_selectable_and_survives_live_grace_until_cleared() {
        let mut graph = CrawlGraph::default();
        graph.set_activity(
            "Finished".into(),
            String::new(),
            String::new(),
            vec![],
            HashSet::new(),
        );
        graph.set_page(7, sample_page("https://live.test", "Live", 1), 100);
        graph.not_live(7, 200);
        let saved = sample_page("https://saved.test", "Saved", 0);
        assert!(graph.set_saved_page(saved));
        assert!(graph.page_is_saved());
        assert_eq!(graph.face(), Face::Browser);
        assert_eq!(graph.current_page().unwrap().url, "https://saved.test");
        graph.choose_face(Some(Face::Activity));
        assert_eq!(graph.face(), Face::Activity);
        graph.choose_face(Some(Face::Browser));
        graph.not_live(7, 10_000);
        assert_eq!(graph.tick(10_000), None);
        assert_eq!(graph.face(), Face::Browser);

        let mut invalid = sample_page("https://invalid.test", "Invalid", 0);
        Arc::make_mut(&mut invalid.image).pixels.clear();
        assert!(!graph.set_saved_page(invalid));
        assert_eq!(graph.current_page().unwrap().url, "https://saved.test");

        graph.clear_page();
        assert!(!graph.page_is_saved());
        assert!(graph.current_page().is_none());
        assert_eq!(graph.face(), Face::Activity);
    }

    #[test]
    fn local_history_can_be_filtered_sorted_and_inspected() {
        use crate::core::{
            http_message::HttpMessage, http_service::HttpService, project_store::ProjectStore,
        };
        use std::sync::Mutex;

        let local = tempfile::tempdir().unwrap();
        let disk = Arc::new(Mutex::new(
            ProjectStore::open(&local.path().join("history"), 0).unwrap(),
        ));
        let entry = |number, request: &[u8]| {
            let mut e = LogEntry::new(
                "Crawl",
                HttpService::new("site.test", 443, true),
                Some(HttpMessage::new(request.to_vec())),
            );
            e.meta.number = number;
            e
        };
        let first = entry(10, b"GET /ordinary HTTP/1.1\r\n\r\n");
        let mut stored = entry(2, b"GET /account HTTP/1.1\r\ncookie: key=value\r\n\r\n");
        stored.set_response(Some(HttpMessage::new(
            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
        )));
        stored.offload(&disk).unwrap();
        let mut model = LatestModel::default();
        model.set(
            vec![Arc::new(first), Arc::new(stored)],
            HashSet::from(["Cookie".into()]),
        );

        assert_eq!(
            model.filtered_rows("  GET ", Some((LatestColumn::Number, true))),
            [1, 0]
        );
        assert_eq!(
            model.filtered_rows("  GET ", Some((LatestColumn::Number, false))),
            [0, 1]
        );
        assert_eq!(model.filtered_rows("", None), [0, 1]);
        assert_eq!(model.filtered_rows("/ACCOUNT", None), [1]);
        assert!(model.filtered_rows("no match", None).is_empty());
        assert_eq!(
            model.filtered_rows("", Some((LatestColumn::Method, false))),
            [0, 1]
        );
        assert_eq!(
            model.filtered_rows("", Some((LatestColumn::Address, true))),
            [1, 0]
        );
        assert_eq!(
            model.filtered_rows("", Some((LatestColumn::Status, false))),
            [1, 0]
        );
        let selected = model.entry(1).unwrap();
        assert!(selected.is_offloaded());
        assert_eq!(selected.meta.number, 2);
        assert_eq!(
            model.row(1).unwrap()[2..],
            ["GET", "https://site.test/account", "204", "Sent"]
        );
        assert_eq!(model.row(0).unwrap()[5], "Not sent");
        assert!(model.entry(2).is_none());
    }

    #[test]
    fn hold_and_grace_period_preserve_rust_crawl_view_timing() {
        assert!(held("http://a/1", "http://a/1", 1000, 1100));
        assert!(!held("http://a/1", "http://a/2", 1000, 1100));
        assert!(held("http://a/1", "http://a/2", 1000, 1000 + HOLD_MS));

        let mut graph = CrawlGraph::default();
        assert_eq!(graph.face(), Face::Empty);

        graph.set_activity(
            "Crawling".into(),
            String::new(),
            "3 locations".into(),
            Vec::new(),
            HashSet::new(),
        );
        assert_eq!(graph.face(), Face::Activity);

        assert!(graph.set_page(1, sample_page("https://a.test/1", "", 1), 1000));
        assert_eq!(graph.face(), Face::Browser);
        assert_eq!(
            graph.current_page().unwrap().display_title(),
            "(untitled page)"
        );
        assert_eq!(
            graph.current_page().unwrap().browsers_label(),
            "1 browser open"
        );

        // Different URL before 1.5s hold expires is skipped; same URL updates immediately
        assert!(!graph.set_page(1, sample_page("https://a.test/2", "Two", 2), 2000));
        assert!(graph.set_page(1, sample_page("https://a.test/1", "Updated", 2), 2000));
        assert_eq!(graph.current_page().unwrap().display_title(), "Updated");
        assert!(graph.set_page(1, sample_page("https://a.test/2", "Two", 2), 1000 + HOLD_MS));
        assert_eq!(graph.current_page().unwrap().url, "https://a.test/2");

        // 5-second grace period keeps browser view alive across short navigation gaps
        graph.not_live(1, 3000);
        assert!(graph.current_page().is_some());
        assert!(graph.tick(4000).is_some());
        assert_eq!(graph.tick(2500 + GRACE_MS + 60), None);
        assert!(graph.current_page().is_none());
        assert_eq!(graph.face(), Face::Activity);
    }

    #[test]
    fn late_page_and_activity_updates_from_other_site_or_task_are_ignored() {
        let mut graph = CrawlGraph::default();
        let gen_a = graph.select_target(Some(1), Some("https://a.test"));
        assert!(graph.set_page_for(
            1,
            Some("https://a.test"),
            Some(gen_a),
            sample_page("https://a.test/home", "Site A", 1),
            1000,
        ));

        let gen_b = graph.select_target(Some(1), Some("https://b.test"));
        assert_ne!(gen_a, gen_b);
        assert!(graph.current_page().is_none());
        assert!(graph.set_page_for(
            1,
            Some("https://b.test"),
            Some(gen_b),
            sample_page("https://b.test/dash", "Site B", 1),
            2000,
        ));
        assert!(graph.set_activity_for(
            1,
            Some("https://b.test"),
            "Auditing".into(),
            "No login".into(),
            "b.test: Auditing, 4 locations".into(),
            vec![],
            HashSet::new(),
        ));

        // Delayed frame & activity from site A (or another task) must not overwrite B
        assert!(!graph.set_page_for(
            1,
            Some("https://a.test"),
            Some(gen_a),
            sample_page("https://a.test/late", "Late A", 2),
            3000,
        ));
        assert!(!graph.set_saved_page_for(
            2,
            Some("https://b.test"),
            None,
            sample_page("https://other-task.test", "Other Task", 0),
        ));
        assert!(!graph.set_activity_for(
            1,
            Some("https://a.test"),
            "Crawling".into(),
            "Old".into(),
            "a.test: stale".into(),
            vec![],
            HashSet::new(),
        ));

        assert_eq!(graph.current_page().unwrap().url, "https://b.test/dash");
        assert_eq!(graph.activity.found, "b.test: Auditing, 4 locations");
    }
}
