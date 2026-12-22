//! Passive crawl switch, counters, capped item log, and listeners
//! from opensuite.target.PassiveCrawl.

use super::link_finder;
use crate::core::{http_text::response_parts, log_entry::LogEntry, scope::Scope};
use std::collections::HashSet;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

const ITEM_CAP: usize = 5000;
const MAX_REFERENCE_BYTES: usize = 8 * 1024 * 1024;

/// A source is an archive row, not a URL: two responses at the same URL can
/// contain different links. The links themselves are never history entries.
#[derive(Clone, Debug)]
pub struct ReferenceSource {
    pub id: usize,
    pub url: String,
    pub links: Vec<String>,
}

/// Project-local projection. Keep it separate from the process-wide activity
/// log so replaying a saved project never emits new capture events.
#[derive(Clone, Debug, Default)]
pub struct ReferenceMap {
    sources: Vec<ReferenceSource>,
    requests: HashSet<String>,
    responses: usize,
    references: usize,
    bytes: usize,
    limited: bool,
}

impl ReferenceMap {
    /// Matching messages with at least one retained reference, in archive order.
    pub fn sources(&self) -> &[ReferenceSource] {
        &self.sources
    }

    /// Count of visible, recorded HTTP responses, including non-HTML responses.
    pub fn responses(&self) -> usize {
        self.responses
    }

    /// Number of distinct source-message and destination pairs retained.
    pub fn references(&self) -> usize {
        self.references
    }

    /// True if a document or the projection reached a processing limit.
    pub fn limited(&self) -> bool {
        self.limited
    }

    /// Whether this resolved URL has a corresponding request in the archive.
    pub fn requested(&self, url: &str) -> bool {
        self.requests.contains(url)
    }

    /// Source filters never erase the evidence of a request elsewhere in the archive.
    pub fn observe(
        &mut self,
        id: usize,
        entry: &crate::Entry,
        visible: bool,
        scope: Option<&Scope>,
    ) {
        use url::Position;
        if !matches!(entry.url.scheme(), "http" | "https") {
            return;
        }
        let url = format!(
            "{}{}",
            entry.origin(),
            &entry.url[Position::BeforePath..Position::AfterQuery]
        );
        if !entry.request.is_empty() {
            self.requests.insert(url.clone());
        }
        if !visible || entry.response.is_empty() || entry.status == 0 {
            return;
        }
        self.responses += 1;
        if !entry.response_media_type().is_some_and(|mime| {
            mime.eq_ignore_ascii_case("text/html")
                || mime.eq_ignore_ascii_case("application/xhtml+xml")
        }) {
            return;
        }
        let (_, body) = response_parts(&entry.response);
        if body.len() > link_finder::MAX_CHARS || self.references == ITEM_CAP {
            self.limited = true;
            return;
        }
        let mut links = link_finder::links(&url, body);
        self.limited |= links.len() == link_finder::MAX_LINKS;
        if let Some(scope) = scope {
            links.retain(|link| url::Url::parse(link).is_ok_and(|url| scope.contains(&url)));
        }
        self.push(ReferenceSource { id, url, links });
    }

    fn push(&mut self, mut source: ReferenceSource) {
        let mut bytes = source.url.len();
        let mut count = 0;
        for link in &source.links {
            if self.references + count == ITEM_CAP
                || self.bytes + bytes + link.len() > MAX_REFERENCE_BYTES
            {
                self.limited = true;
                break;
            }
            bytes += link.len();
            count += 1;
        }
        if count > 0 {
            source.links.truncate(count);
            self.references += count;
            self.bytes += bytes;
            self.sources.push(source);
        }
    }

    /// Merge the next non-overlapping archive batch in source ID order.
    pub fn append(&mut self, batch: Self) {
        self.responses += batch.responses;
        self.limited |= batch.limited;
        self.requests.extend(batch.requests);
        for source in batch.sources {
            self.push(source);
        }
    }
}

pub type LogListener = Arc<dyn Fn(&str) + Send + Sync>;
pub type ChangeListener = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrawlItem {
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: String,
    pub mime: String,
}

pub struct PassiveCrawl {
    enabled: AtomicBool,
    added: AtomicUsize,
    processed: AtomicUsize,
    items: Mutex<Vec<CrawlItem>>,
    listeners: Mutex<(Option<LogListener>, Option<ChangeListener>)>,
}

impl Default for PassiveCrawl {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveCrawl {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            added: AtomicUsize::new(0),
            processed: AtomicUsize::new(0),
            items: Mutex::new(Vec::new()),
            listeners: Mutex::default(),
        }
    }

    pub fn shared() -> &'static Arc<Self> {
        static SHARED: OnceLock<Arc<PassiveCrawl>> = OnceLock::new();
        SHARED.get_or_init(|| Arc::new(Self::new()))
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
    }

    pub fn listen(&self, log_line: Option<LogListener>, on_change: Option<ChangeListener>) {
        let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        *guard = (log_line, on_change);
    }

    pub fn items_added(&self) -> usize {
        self.added.load(Ordering::Relaxed)
    }

    pub fn responses_processed(&self) -> usize {
        self.processed.load(Ordering::Relaxed)
    }

    pub fn reset(&self) {
        self.added.store(0, Ordering::Release);
        self.processed.store(0, Ordering::Release);
        self.items.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn items(&self) -> Vec<CrawlItem> {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn response_processed_entry(&self, entry: &LogEntry) {
        let status = entry.response_info().status;
        self.record(
            entry.meta.service.host(),
            &entry.request_info().method,
            entry.path_and_query(),
            &if status == 0 {
                String::new()
            } else {
                status.to_string()
            },
            &entry.response_info().mime,
        );
        self.response_processed_url(&entry.url());
    }

    pub fn link_added_entry(&self, link: &str, from: &str, host: &str, path: &str) {
        self.record(host, "", path, "", "");
        self.link_added_url(link, from);
    }

    pub fn response_processed_url(&self, url: &str) {
        self.processed.fetch_add(1, Ordering::Relaxed);
        self.added.fetch_add(1, Ordering::Relaxed);
        self.emit(&format!("Adding response {url} to site map"));
    }

    pub fn link_added_url(&self, link: &str, from: &str) {
        self.added.fetch_add(1, Ordering::Relaxed);
        self.emit(&format!(
            "Adding link {link} in response {from} to site map"
        ));
    }

    fn record(&self, host: &str, method: &str, path: &str, status: &str, mime: &str) {
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < ITEM_CAP {
            guard.push(CrawlItem {
                host: host.to_owned(),
                method: method.to_owned(),
                path: path.to_owned(),
                status: status.to_owned(),
                mime: mime.to_owned(),
            });
        }
    }

    fn emit(&self, msg: &str) {
        let (log_cb, change_cb) = {
            let guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            (guard.0.clone(), guard.1.clone())
        };
        if let Some(log) = log_cb {
            log(msg);
        }
        if let Some(change) = change_cb {
            change();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_html_bodies_contribute_and_a_capped_document_is_marked() {
        let project = crate::Project::from_har(
            br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://demo.invalid/a"},"response":{"status":200}}
        ]}}"#,
        )
        .unwrap();
        let mut entry = project.entries[0].clone();
        let mut map = ReferenceMap::default();
        entry.response = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n<img src='/ignore'>".into();
        map.observe(0, &entry, true, None);
        assert_eq!(map.responses(), 1);
        assert!(map.sources().is_empty());
        assert!(!map.limited());

        entry.response = "HTTP/1.1 200 OK\nContent-Type: text/html\nX-Test: href='/no'\n\n".into();
        for n in 0..=link_finder::MAX_LINKS {
            entry.response.push_str(&format!("<img src='/{n}'>"));
        }
        map.observe(1, &entry, true, None);
        assert_eq!(map.responses(), 2);
        assert_eq!(map.references(), link_finder::MAX_LINKS);
        assert_eq!(map.sources()[0].links[0], "https://demo.invalid/0");
        assert!(map.limited());
    }

    #[test]
    fn duplicate_logo_is_one_reference_per_source_and_never_an_exchange() {
        let project = crate::Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://demo.invalid/a"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html; charset=utf-8"}],"content":{"text":"<img src='/logo'><a href='/logo#top'>"}}},
            {"request":{"method":"GET","url":"https://demo.invalid/b"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/xhtml+xml"}],"content":{"text":"<img src='/logo'><img src='//cdn.invalid/logo'>"}}}
        ]}}"#).unwrap();
        let mut map = ReferenceMap::default();
        for (id, entry) in project.entries.iter().enumerate() {
            map.observe(id, entry, true, None);
        }
        assert_eq!(map.responses(), 2);
        assert_eq!(map.sources().len(), 2);
        assert_eq!(map.sources()[0].id, 0);
        assert_eq!(map.sources()[0].links, ["https://demo.invalid/logo"]);
        assert_eq!(map.sources()[1].id, 1);
        assert_eq!(
            map.sources()[1].links,
            ["https://demo.invalid/logo", "https://cdn.invalid/logo"]
        );
        assert_eq!(map.references(), 3);
        assert!(!map.requested("https://demo.invalid/logo"));
        assert_eq!(project.entries.len(), 2);
        assert_eq!(project.site_map()["https://demo.invalid"].len(), 2);

        // Even a filtered-out request counts, but not as a completed response.
        let mut request = project.entries[0].clone();
        request.status = 0;
        request.response.clear();
        request.url.set_path("/logo");
        request.url.set_query(Some("v=1"));
        let mut next = ReferenceMap::default();
        next.observe(2, &request, false, None);
        map.append(next);
        assert!(!map.requested("https://demo.invalid/logo"));
        request.url.set_query(None);
        let mut next = ReferenceMap::default();
        next.observe(3, &request, false, None);
        map.append(next);
        assert!(map.requested("https://demo.invalid/logo"));
        assert!(!map.requested("https://cdn.invalid/logo"));
        assert_eq!(map.responses(), 2);
        assert_eq!(map.references(), 3);
    }
}
