//! Saved Organizer items and change notifications from organizer.OrganizerStore.
use super::organizer_item::{INBOX, OrganizerItem};
use crate::Review;
use indexmap::IndexSet;

/// Partial update patch for an [`OrganizerItem`] keyed by `transaction_id`,
/// preventing unspecified fields from overwriting existing collection/status values.
#[derive(Clone, Debug, Default)]
pub struct OrganizerPatch {
    pub transaction_id: String,
    pub collection: Option<String>,
    pub status: Option<Review>,
    pub caption: Option<String>,
    pub notes: Option<String>,
    pub source_tool: Option<String>,
}

#[derive(Default)]
pub struct OrganizerStore {
    items: Vec<OrganizerItem>,
    listeners: Vec<Box<dyn Fn() + Send + Sync>>,
}

impl OrganizerStore {
    pub fn all(&self) -> &[OrganizerItem] {
        &self.items
    }
    pub fn snapshot(&self) -> Vec<OrganizerItem> {
        self.items.clone()
    }
    pub fn restore(&mut self, items: Vec<OrganizerItem>) {
        self.items = items;
        self.changed();
    }
    pub fn add(&mut self, item: OrganizerItem) {
        self.items.push(item);
        self.changed();
    }
    pub fn remove(&mut self, index: usize) -> Option<OrganizerItem> {
        let removed = (index < self.items.len()).then(|| self.items.remove(index));
        if removed.is_some() {
            self.changed();
        }
        removed
    }
    pub fn edit(&mut self, index: usize, update: impl FnOnce(&mut OrganizerItem)) -> bool {
        let Some(item) = self.items.get_mut(index) else {
            return false;
        };
        update(item);
        self.changed();
        true
    }
    /// Finds an item's index by its stable `transaction_id`, if present.
    pub fn find_by_transaction_id(&self, id: &str) -> Option<usize> {
        if id.is_empty() {
            return None;
        }
        self.items
            .iter()
            .position(|item| item.transaction_id.as_deref() == Some(id))
    }

    /// Inserts `item` or merges it into the existing item sharing its `transaction_id`,
    /// returning `(added, index)` without duplicating rows or silently resetting an
    /// existing collection to `"Inbox"` / empty status.
    pub fn upsert_by_transaction_id(&mut self, mut item: OrganizerItem) -> (bool, usize) {
        if let Some(id) = item.transaction_id.as_deref().filter(|s| !s.is_empty())
            && let Some(idx) = self.find_by_transaction_id(id)
            && let Some(existing) = self.items.get_mut(idx)
        {
            let incoming_col = item.collection.trim();
            let existing_col = existing.collection();
            if incoming_col.is_empty()
                || (incoming_col.eq_ignore_ascii_case(INBOX)
                    && !existing_col.eq_ignore_ascii_case(INBOX))
            {
                item.collection = existing.collection.clone();
            }
            if item.status.trim().is_empty() {
                item.status = existing.status.clone();
            }
            if item.source_tool.trim().is_empty() {
                item.source_tool = existing.source_tool.clone();
            }
            if item.notes.is_empty() {
                item.notes = existing.notes.clone();
            }
            if item.caption.is_empty() {
                item.caption = existing.caption.clone();
            }
            if item.request.is_none() {
                item.request = existing.request.clone();
            }
            if item.response.is_none() {
                item.response = existing.response.clone();
            }
            if item.service.is_none() {
                item.service = existing.service.clone();
            }
            *existing = item;
            self.changed();
            return (false, idx);
        }
        let idx = self.items.len();
        self.add(item);
        (true, idx)
    }

    /// Applies an explicit partial [`OrganizerPatch`] to the item matching `transaction_id`.
    /// Returns `Some(index)` if a matching item was updated.
    pub fn apply_patch_by_transaction_id(&mut self, patch: OrganizerPatch) -> Option<usize> {
        let idx = self.find_by_transaction_id(&patch.transaction_id)?;
        let item = self.items.get_mut(idx)?;
        if let Some(col) = patch.collection {
            item.move_to_collection(&col);
        }
        if let Some(status) = patch.status {
            item.set_review_status(status);
        }
        if let Some(caption) = patch.caption {
            item.caption = caption;
        }
        if let Some(notes) = patch.notes {
            item.notes = notes;
        }
        if let Some(tool) = patch.source_tool.filter(|t| !t.trim().is_empty()) {
            item.source_tool = tool;
        }
        self.changed();
        Some(idx)
    }

    /// Moves the item at `index` to `collection` while preserving its annotations and source.
    pub fn move_to_collection(&mut self, index: usize, collection: &str) -> bool {
        self.edit(index, |item| item.move_to_collection(collection))
    }
    /// Returns indices of all items currently stored in `collection` (case-insensitive).
    pub fn in_collection(&self, collection: &str) -> Vec<usize> {
        let want = if collection.trim().is_empty() {
            INBOX
        } else {
            collection.trim()
        };
        self.items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| item.collection().eq_ignore_ascii_case(want).then_some(idx))
            .collect()
    }
    /// Lists all distinct collection names in insertion order, starting with Inbox (O(n)).
    pub fn collections(&self) -> Vec<String> {
        let mut seen: IndexSet<&str> = IndexSet::with_capacity(self.items.len() + 1);
        seen.insert(INBOX);
        for item in &self.items {
            seen.insert(item.collection());
        }
        seen.into_iter().map(str::to_owned).collect()
    }
    pub fn clear(&mut self) {
        self.items.clear();
        self.changed();
    }
    pub fn add_listener(&mut self, callback: impl Fn() + Send + Sync + 'static) {
        self.listeners.push(Box::new(callback));
    }
    pub fn changed(&self) {
        for listener in &self.listeners {
            listener();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{http_message::HttpMessage, http_service::HttpService};

    #[test]
    fn items_can_be_added_restored_and_cleared() {
        let mut store = OrganizerStore::default();
        let mut it = OrganizerItem::new(
            Some(HttpService::new("x.example", 443, true)),
            Some(HttpMessage::new(
                b"GET /a HTTP/1.1\r\nHost: x.example\r\n\r\n".to_vec(),
            )),
            None,
            "login request",
            "proxy",
        );
        it.status = "in progress".into();
        it.notes = "check the token".into();
        store.add(it.clone());
        assert_eq!(store.all().len(), 1);
        store.clear();
        assert!(store.all().is_empty());
        store.restore(vec![it]);
        assert_eq!(store.all().len(), 1);
    }

    #[test]
    fn items_survive_serialization_with_status_notes_and_messages() {
        let mut it = OrganizerItem::new(
            Some(HttpService::new("app.example", 80, false)),
            Some(HttpMessage::new(
                b"POST /x HTTP/1.1\r\nHost: app.example\r\n\r\nbody".to_vec(),
            )),
            Some(HttpMessage::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            )),
            "cap",
            "repeater",
        );
        it.status = "done".into();
        it.notes = "verified".into();

        let encoded = serde_json::to_vec(&vec![it]).unwrap();
        let back: Vec<OrganizerItem> = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(back.len(), 1);
        let r = &back[0];
        assert_eq!(r.status_label(), "Done");
        assert_eq!(r.notes, "verified");
        assert_eq!(r.source_tool, "repeater");
        assert_eq!(r.host(), "app.example");
        assert_eq!(r.request.as_ref().unwrap().method(), "POST");
        assert_eq!(r.response.as_ref().unwrap().status_code(), 200);
    }

    #[test]
    fn moving_item_between_collections_preserves_notes_and_source_tool() {
        let mut store = OrganizerStore::default();
        let mut item = OrganizerItem::new(
            Some(HttpService::new("k.example", 443, true)),
            Some(HttpMessage::new(
                b"GET /k HTTP/1.1\r\nHost: k.example\r\n\r\n".to_vec(),
            )),
            None,
            "K",
            "Proxy",
        );
        item.collection = "A".into();
        item.notes = "Catatan tinjau K".into();
        item.status = "In progress".into();
        store.add(item);

        assert_eq!(store.in_collection("A"), [0]);
        assert!(store.move_to_collection(0, "B"));
        assert!(store.in_collection("A").is_empty());
        assert_eq!(store.in_collection("B"), [0]);

        let moved = &store.all()[0];
        assert_eq!(moved.collection(), "B");
        assert_eq!(moved.notes, "Catatan tinjau K");
        assert_eq!(moved.source_tool, "Proxy");
        assert_eq!(moved.status_label(), "In progress");
    }

    #[test]
    fn project_organizer_items_and_entry_conversions_preserve_metadata_and_upsert_by_id() {
        use crate::{Annotation, Entry, Project, Review};

        let mut project = Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://one.example/plain"},"response":{"status":200}},
            {"request":{"method":"POST","url":"https://two.example/bookmarked"},"response":{"status":201,"content":{"text":"saved"}}}
        ]}}"#).unwrap();
        project.entries[1].transaction_id = Some("proxy:101".into());
        project.entries[1].tool = Some("Proxy".into());
        project.entries[1].annotation = Some(Annotation {
            source_tool: "Proxy".into(),
            saved_at: "2026-12-15T10:00:00Z".into(),
            caption: "Login".into(),
            collection: "Audit".into(),
            status: Review::InProgress,
            notes: "Inspect token".into(),
        });
        let mut copy = project.entries[0].http_copy();
        copy.transaction_id = Some("copy:1".into());
        copy.annotation = Some(Annotation {
            source_tool: "Intercept".into(),
            collection: "Copies".into(),
            status: Review::Done,
            notes: "Intercept copy".into(),
            ..Default::default()
        });
        project.organizer_copies.push(copy);

        let items = project.organizer_items();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].transaction_id.as_deref(), Some("proxy:101"));
        assert_eq!(items[0].collection(), "Audit");
        assert_eq!(items[0].source_tool, "Proxy");
        assert_eq!(items[0].status_label(), "In progress");
        assert_eq!(items[0].notes, "Inspect token");
        assert_eq!(items[0].host(), "two.example");
        assert_eq!(items[0].request.as_ref().unwrap().method(), "POST");
        assert_eq!(items[0].response.as_ref().unwrap().status_code(), 201);
        assert_eq!(items[1].collection(), "Copies");

        let mut store = OrganizerStore::default();
        project.sync_organizer_store(&mut store);
        assert_eq!(store.find_by_transaction_id("proxy:101"), Some(0));

        let mut update = OrganizerItem::default();
        update.transaction_id = Some("proxy:101".into());
        update.collection = "Confirmed".into();
        update.status = "Done".into();
        let (added, idx) = store.upsert_by_transaction_id(update);
        assert!(!added);
        assert_eq!(idx, 0);
        assert_eq!(store.all().len(), 2);
        assert_eq!(store.all()[0].collection(), "Confirmed");
        assert_eq!(store.all()[0].notes, "Inspect token");
        assert_eq!(store.all()[0].source_tool, "Proxy");

        let mut target: Entry = project.entries[0].clone();
        store.all()[0].apply_to_entry(&mut target);
        let ann = target.annotation.as_ref().unwrap();
        assert_eq!(ann.collection, "Confirmed");
        assert_eq!(ann.status, Review::Done);
        assert_eq!(ann.notes, "Inspect token");
        assert_eq!(ann.source_tool, "Proxy");
    }

    #[test]
    fn upsert_preserves_collection_when_default_inbox_and_remove_skips_listener_on_miss() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let mut store = OrganizerStore::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        store.add_listener(move || {
            hits_bg.fetch_add(1, Ordering::Relaxed);
        });

        let mut item = OrganizerItem::new(None, None, None, "cap", "Proxy");
        item.transaction_id = Some("tx:9".into());
        item.collection = "Audit".into();
        item.set_review_status(Review::InProgress);
        store.add(item);
        let after_add = hits.load(Ordering::Relaxed);

        // Removing an out-of-range index must NOT trigger listeners.
        assert!(store.remove(99).is_none());
        assert_eq!(hits.load(Ordering::Relaxed), after_add);

        // Upserting with default Inbox collection must preserve "Audit".
        let mut default_update = OrganizerItem::default();
        default_update.transaction_id = Some("tx:9".into());
        default_update.status = String::new();
        let (added, idx) = store.upsert_by_transaction_id(default_update);
        assert!(!added);
        assert_eq!(idx, 0);
        assert_eq!(store.all()[0].collection(), "Audit");
        assert_eq!(store.all()[0].review_status(), Review::InProgress);

        // Explicit patch updates only requested fields.
        assert_eq!(
            store.apply_patch_by_transaction_id(OrganizerPatch {
                transaction_id: "tx:9".into(),
                collection: Some("Confirmed".into()),
                status: Some(Review::Done),
                ..Default::default()
            }),
            Some(0)
        );
        assert_eq!(store.all()[0].collection(), "Confirmed");
        assert_eq!(store.all()[0].review_status(), Review::Done);
        assert_eq!(store.collections(), ["Inbox", "Confirmed"]);
    }
}
