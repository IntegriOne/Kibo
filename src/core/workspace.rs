use super::{Project, Result, history_filter::HistoryFilter};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use url::Position;

pub(super) const FILE_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Document<T> {
    version: u8,
    project: T,
}

pub fn read_local(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take(FILE_LIMIT as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > FILE_LIMIT {
        return Err("File exceeds 64 MiB".into());
    }
    Ok(data)
}

pub fn save_local(path: &Path, data: &[u8]) -> Result<()> {
    if data.len() > FILE_LIMIT {
        return Err("File exceeds 64 MiB; nothing written".into());
    }
    save_local_with(path, |out| out.write_all(data).map_err(Into::into))
}

struct BoundedWriter<W> {
    output: W,
    remaining: usize,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.remaining {
            return Err(io::Error::other(
                "File exceeds 64 MiB; destination unchanged",
            ));
        }
        let n = self.output.write(buf)?;
        self.remaining -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub(crate) fn save_local_with(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    write_local(path, false, write)
}

pub(crate) fn write_local(
    path: &Path,
    create_new: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut out = BoundedWriter {
            output: BufWriter::new(tmp.as_file_mut()),
            remaining: FILE_LIMIT,
        };
        write(&mut out)?;
        out.flush()?;
    }
    tmp.as_file().sync_all()?;
    if create_new {
        tmp.persist_noclobber(path)?;
    } else {
        tmp.persist(path)?;
    }
    Ok(())
}

/// Outcome of inserting or merging a transaction entry into a project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryUpsert {
    Added(usize),
    Updated(usize),
}

impl EntryUpsert {
    pub fn index(self) -> usize {
        match self {
            Self::Added(i) | Self::Updated(i) => i,
        }
    }

    pub fn is_updated(self) -> bool {
        matches!(self, Self::Updated(_))
    }
}

impl Project {
    fn sync_entry_tx_index(&mut self) {
        if self.entry_tx_index.scanned > self.entries.len() {
            self.entry_tx_index.map.clear();
            self.entry_tx_index.scanned = 0;
        }
        if self.entry_tx_index.scanned < self.entries.len() {
            for (idx, entry) in self
                .entries
                .iter()
                .enumerate()
                .skip(self.entry_tx_index.scanned)
            {
                if let Some(id) = entry.transaction_id.as_deref().filter(|s| !s.is_empty()) {
                    self.entry_tx_index.map.insert(id.to_owned(), idx);
                }
            }
            self.entry_tx_index.scanned = self.entries.len();
        }
    }

    /// Returns true if a transaction entry with `id` is already stored in RAM.
    pub fn contains_transaction_id(&mut self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        self.sync_entry_tx_index();
        self.entry_tx_index.map.get(id).is_some_and(|&idx| {
            self.entries
                .get(idx)
                .and_then(|e| e.transaction_id.as_deref())
                == Some(id)
        })
    }

    /// Projects all bookmarked project entries and Intercept Organizer copies into
    /// shared `OrganizerItem` values for non-UI stores and MCP inspection.
    pub fn organizer_items(&self) -> Vec<crate::organizer::organizer_item::OrganizerItem> {
        self.entries
            .iter()
            .chain(&self.organizer_copies)
            .filter_map(crate::organizer::organizer_item::OrganizerItem::from_entry)
            .collect()
    }

    /// Synchronizes a `SuiteContext` `OrganizerStore` snapshot from this project's
    /// bookmarked entries and Intercept Organizer copies.
    pub fn sync_organizer_store(
        &self,
        store: &mut crate::organizer::organizer_store::OrganizerStore,
    ) {
        store.restore(self.organizer_items());
    }

    /// Inserts a finding or merges a revision into the matching finding (`identity_key()`),
    /// returning `(added_new, index)` while preserving existing evidence and attribution.
    pub fn upsert_issue(&mut self, incoming: crate::reports::Issue) -> (bool, usize) {
        let key = incoming.identity_key();
        if let Some((idx, existing)) = self
            .issues
            .iter_mut()
            .enumerate()
            .find(|(_, item)| item.identity_key() == key)
        {
            existing.merge_revision(&incoming);
            return (false, idx);
        }
        let idx = self.issues.len();
        self.issues.push(incoming);
        (true, idx)
    }

    /// Inserts a new entry or merges an update into the existing row sharing its `transaction_id`.
    pub fn upsert_entry(&mut self, entry: super::Entry) -> EntryUpsert {
        self.sync_entry_tx_index();
        if let Some(id) = entry.transaction_id.as_deref().filter(|s| !s.is_empty())
            && let Some(&idx) = self.entry_tx_index.map.get(id)
            && self
                .entries
                .get(idx)
                .and_then(|e| e.transaction_id.as_deref())
                == Some(id)
        {
            self.entries[idx].merge_from(entry);
            self.header_audit = None;
            return EntryUpsert::Updated(idx);
        }
        let idx = self.entries.len();
        if let Some(id) = entry.transaction_id.as_deref().filter(|s| !s.is_empty()) {
            self.entry_tx_index.map.insert(id.to_owned(), idx);
        }
        self.entries.push(entry);
        self.entry_tx_index.scanned = self.entries.len();
        self.header_audit = None;
        EntryUpsert::Added(idx)
    }

    pub fn load_capture(path: &Path) -> Result<Self> {
        let data = read_local(path)?;
        if data.starts_with(b"OTR1") {
            return super::rust_capture::read(&data);
        }
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
        {
            Self::from_items_xml(&data)
        } else {
            Self::from_har(&data)
        }
    }

    /// Reads an OTR1 project/capture read-only, recovering intact records alongside warnings.
    pub fn recover_capture(
        path: &Path,
    ) -> Result<(Self, super::project_store::RecoveryReport, Vec<String>)> {
        if super::project_store::ProjectStore::looks_like_store(path) {
            return super::rust_capture::read_recovered(path);
        }
        let project = Self::load_capture(path)?;
        Ok((
            project,
            super::project_store::RecoveryReport::default(),
            Vec::new(),
        ))
    }

    /// Merge or append a capture, deduplicating rows by `transaction_id` while
    /// keeping newly added range and updated indices separate.
    pub fn merge_capture(&mut self, mut capture: Self) -> (std::ops::Range<usize>, Vec<usize>) {
        let start = self.entries.len();
        let mut updated = Vec::new();
        if !capture.entries.is_empty() {
            self.header_audit = None;
            let entries = std::mem::take(&mut capture.entries);
            let mut reviews = capture.frame_reviews;
            for (src_index, entry) in entries.into_iter().enumerate() {
                let outcome = self.upsert_entry(entry);
                let dst_index = outcome.index();
                if outcome.is_updated() {
                    updated.push(dst_index);
                }
                if let Some(mut row) = reviews.remove(&src_index) {
                    let frame_len = self.entries[dst_index].frames.len();
                    row.retain(|&frame, _| frame < frame_len);
                    if !row.is_empty() {
                        self.frame_reviews.entry(dst_index).or_default().extend(row);
                    }
                }
            }
        }
        (start..self.entries.len(), updated)
    }

    /// Append a capture as one operation. Review keys belong to the source
    /// capture and must follow their exchanges into the destination project.
    pub fn append_capture(&mut self, capture: Self) -> std::ops::Range<usize> {
        self.merge_capture(capture).0
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.write_project(path, false)
    }

    /// Create a new project without replacing an existing file.
    pub fn create(&self, path: &Path) -> Result<()> {
        self.write_project(path, true)
    }

    fn write_project(&self, path: &Path, create_new: bool) -> Result<()> {
        if let Some(settings) = &self.proxy_interception {
            settings.validate()?;
        }
        write_local(path, create_new, |out| {
            serde_json::to_writer(
                out,
                &Document {
                    version: 1,
                    project: self,
                },
            )?;
            Ok(())
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let doc: Document<Self> = serde_json::from_slice(&read_local(path)?)?;
        if doc.version != 1 {
            return Err("Unsupported Rust project version".into());
        }
        // Orphaned review keys must never match exchanges appended later.
        let mut project = doc.project;
        if let Some(settings) = &project.proxy_interception {
            settings.validate()?;
        }
        project.draft_info.truncate(project.drafts.len());
        for tab in &mut project.draft_info {
            if tab.websocket || tab.source.is_some_and(|i| i >= project.entries.len()) {
                tab.source = None;
            }
        }
        project.frame_reviews.retain(|&i, row| {
            let Some(entry) = project.entries.get(i) else {
                return false;
            };
            row.retain(|&j, _| j < entry.frames.len());
            !row.is_empty()
        });
        Ok(project)
    }

    /// A manual addition is an independent history row. The site map resolves
    /// duplicate method/path pairs to the latest row while keeping both copies.
    pub fn add_site_map_item(&mut self, entry: crate::Entry) -> Option<usize> {
        if entry.request.is_empty() || !matches!(entry.url.scheme(), "http" | "https") {
            return None;
        }
        let index = self.entries.len();
        self.entries.push(entry);
        self.header_audit = None;
        Some(index)
    }

    pub fn site_map(&self) -> BTreeMap<String, BTreeMap<String, usize>> {
        self.site_map_scoped(false)
    }

    pub fn site_map_scoped(
        &self,
        in_scope_only: bool,
    ) -> BTreeMap<String, BTreeMap<String, usize>> {
        let mut sites = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (index, e) in self.entries.iter().enumerate() {
            if in_scope_only && !self.scope.contains(&e.url) {
                continue;
            }
            let path = &e.url[Position::BeforePath..Position::AfterQuery];
            sites
                .entry(e.origin())
                .or_default()
                .insert(format!("{} {path}", e.method), index);
        }
        sites
    }

    pub fn filter(&self, query: &str, saved_only: bool) -> Vec<usize> {
        self.filter_scoped(query, saved_only, false)
    }

    pub fn filter_scoped(&self, query: &str, saved_only: bool, in_scope_only: bool) -> Vec<usize> {
        self.filter_history(query, saved_only, in_scope_only, &HistoryFilter::default())
    }

    pub fn filter_history(
        &self,
        query: &str,
        saved_only: bool,
        in_scope_only: bool,
        filters: &HistoryFilter,
    ) -> Vec<usize> {
        self.matching_history(query, in_scope_only, filters, |e| {
            !saved_only || e.annotation.is_some()
        })
    }

    /// In script mode only the quick URL search precedes the script.
    pub fn proxy_rows(
        &self,
        query: &str,
        settings: &super::history_filter::ProxyHistory,
    ) -> Vec<usize> {
        if settings.off {
            return (0..self.entries.len())
                .rev()
                .filter(|&i| !self.entries[i].websocket_only())
                .collect();
        }
        if !settings.script_mode {
            return self.filter_proxy_history(query, settings.scope_only, &settings.filter);
        }
        let query = query.trim().to_lowercase();
        self.matching_history("", false, &HistoryFilter::default(), |e| {
            !e.websocket_only()
                && (query.is_empty() || e.url.as_str().to_lowercase().contains(&query))
                && settings.script.matches(e)
        })
    }

    /// Proxy's quick field searches the URL independently of full message text.
    pub fn filter_proxy_history(
        &self,
        query: &str,
        in_scope_only: bool,
        filters: &HistoryFilter,
    ) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        self.matching_history("", in_scope_only, filters, |entry| {
            !entry.websocket_only()
                && (query.is_empty() || entry.url.as_str().to_lowercase().contains(&query))
        })
    }

    /// Target keeps the latest exchange for each method and URL. Apply the
    /// view filters after choosing the latest, so a hidden response never
    /// accidentally exposes an earlier version of the same resource.
    pub fn filter_site_map(
        &self,
        query: &str,
        in_scope_only: bool,
        filters: &HistoryFilter,
    ) -> Vec<usize> {
        let mut seen = std::collections::HashSet::new();
        self.matching_history(query, in_scope_only, filters, |e| {
            seen.insert((
                e.method.as_str(),
                e.url.scheme(),
                &e.url[Position::BeforeHost..Position::AfterQuery],
            ))
        })
    }

    /// Checks whether a single entry matches the active Proxy history filter settings.
    pub fn proxy_entry_matches(
        &self,
        entry: &super::Entry,
        query: &str,
        settings: &super::history_filter::ProxyHistory,
    ) -> bool {
        if entry.websocket_only() {
            return false;
        }
        if settings.off {
            return true;
        }
        let q = query.trim().to_lowercase();
        let url_ok = q.is_empty() || entry.url.as_str().to_lowercase().contains(&q);
        if !url_ok {
            return false;
        }
        if settings.script_mode {
            return settings.script.matches(entry);
        }
        (!settings.scope_only || self.scope.contains(&entry.url)) && settings.filter.matches(entry)
    }

    /// Checks whether a single entry matches the general Logger/history filter settings.
    pub fn history_entry_matches(
        &self,
        entry: &super::Entry,
        query: &str,
        saved_only: bool,
        in_scope_only: bool,
        filters: &HistoryFilter,
    ) -> bool {
        let q = query.trim().to_lowercase();
        self.entry_matches_query(
            entry,
            &q,
            !saved_only || entry.annotation.is_some(),
            in_scope_only,
            filters,
        )
    }

    fn entry_matches_query(
        &self,
        e: &super::Entry,
        q_lower: &str,
        include: bool,
        in_scope_only: bool,
        filters: &HistoryFilter,
    ) -> bool {
        if !include || (in_scope_only && !self.scope.contains(&e.url)) || !filters.matches(e) {
            return false;
        }
        if q_lower.is_empty() {
            return true;
        }
        let has = |s: &str| s.to_lowercase().contains(q_lower);
        has(e.url.as_str())
            || has(&e.method)
            || has(&e.status.to_string())
            || e.annotation
                .as_ref()
                .is_some_and(|a| has(&a.caption) || has(&a.collection) || has(&a.notes))
            || has(&e.request)
            || e.frames.iter().any(|f| has(&f.data))
            || has(&e.response)
    }

    fn matching_history<'a>(
        &'a self,
        query: &str,
        in_scope_only: bool,
        filters: &HistoryFilter,
        mut include: impl FnMut(&'a super::Entry) -> bool,
    ) -> Vec<usize> {
        let q = query.trim().to_lowercase();
        self.entries
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, e)| {
                let included = include(e);
                self.entry_matches_query(e, &q, included, in_scope_only, filters)
                    .then_some(index)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_generated_output_preserves_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("existing.xml");
        save_local(&path, b"original").unwrap();
        let result = save_local_with(&path, |output| {
            let mut bounded = BoundedWriter {
                output,
                remaining: 4,
            };
            bounded.write_all(b"part")?;
            bounded.write_all(b"overflow")?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
