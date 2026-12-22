//! Ordered review of saved messages. Only IDs live here, never sockets or payloads.
mod edits;
pub use edits::{CopyOptions, EditedCopies, HttpSummary};

use super::{local_listener::WebSocketReview, proxy_rule::ReviewRules};
use crate::{
    Entry, Project,
    core::scope::Scope,
    websocket::{Direction, FrameIndex, SavedMessage},
};
use indexmap::IndexSet;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Item {
    Http(usize),
    Frame(usize),
}

#[derive(Default)]
struct HttpReview {
    response: bool,
    response_due: bool,
}

impl HttpReview {
    fn matching(entry: &Entry, scope: &Scope, rules: &ReviewRules) -> Option<Self> {
        if entry.request.is_empty() && entry.response.is_empty() {
            return None;
        }
        let [request, response] = rules.classify(entry, scope);
        let request = request && !entry.request.is_empty();
        let response = response && !entry.response.is_empty();
        (request || response).then_some(Self {
            response: !request,
            response_due: request && response,
        })
    }
}

enum Captured {
    Http(usize, HttpReview),
    Frame(FrameIndex),
}

/// Apply the same direction and scope choices to data messages in a capture.
pub fn matching_frames<'a>(
    entry: &'a Entry,
    scope: &Scope,
    review: WebSocketReview,
) -> impl Iterator<Item = usize> + 'a {
    let enabled = (review.client_to_server || review.server_to_client)
        && (!review.in_scope_only || scope.contains(&entry.url));
    entry
        .frames
        .iter()
        .enumerate()
        .filter_map(move |(index, frame)| {
            if !enabled || !matches!(frame.opcode, 1 | 2) || !frame.has_payload() {
                return None;
            }
            match Direction::from_capture(&frame.direction) {
                Direction::Outgoing if review.client_to_server => Some(index),
                Direction::Incoming if review.server_to_client => Some(index),
                _ => None,
            }
        })
}

#[derive(Default)]
pub struct ArchiveQueue {
    order: IndexSet<Item>,
    http: HashMap<usize, HttpReview>,
    selected: usize,
    next_frame: usize,
    revision: u64,
}

impl ArchiveQueue {
    pub fn rows(&self) -> &IndexSet<Item> {
        &self.order
    }

    pub fn selected(&self) -> usize {
        self.selected
    }

    pub fn current(&self) -> Option<Item> {
        self.order.get_index(self.selected).copied()
    }

    /// Reject delayed controls when a selection, side or batch has changed.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn invalidate(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn add_http(&mut self, id: usize) {
        self.insert_http(id, HttpReview::default());
    }

    fn insert_http(&mut self, id: usize, review: HttpReview) {
        if self.order.insert(Item::Http(id)) {
            self.http.insert(id, review);
            self.invalidate();
        }
    }

    pub fn classify_http(&mut self, id: usize, entry: &Entry, scope: &Scope, rules: &ReviewRules) {
        if !self.http.contains_key(&id)
            && let Some(review) = HttpReview::matching(entry, scope, rules)
        {
            self.insert_http(id, review);
        }
    }

    /// Merge interleaved connections within a new import. Existing rows,
    /// their selection and drafts always precede the incoming batch.
    pub fn enqueue_capture(
        &mut self,
        project: &Project,
        rows: impl Iterator<Item = usize>,
        rules: &ReviewRules,
        websocket: WebSocketReview,
        mut save_frame: impl FnMut(usize, SavedMessage),
    ) {
        let mut batch = Vec::new();
        for id in rows {
            let Some(entry) = project.entries.get(id) else {
                continue;
            };
            if self.http.contains_key(&id) {
                continue;
            }
            if let Some(review) = HttpReview::matching(entry, &project.scope, rules) {
                let time = chrono::DateTime::parse_from_rfc3339(&entry.time)
                    .ok()
                    .map(|t| t.timestamp_micros() as f64 / 1_000_000.);
                batch.push((time, Captured::Http(id, review)));
            }
            for j in matching_frames(entry, &project.scope, websocket) {
                let time = entry.frames[j].time.filter(|t| t.is_finite());
                batch.push((time, Captured::Frame((id, j))));
            }
        }
        // As in WebSocket history, preserve file order across missing times
        // and use a stable sort for identical capture timestamps.
        for run in batch.split_mut(|(time, _)| time.is_none()) {
            run.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        }
        for (_, item) in batch {
            match item {
                Captured::Http(id, review) => self.insert_http(id, review),
                Captured::Frame(key) => {
                    if let Some(message) = project.saved_message(key) {
                        save_frame(self.add_frame(), message);
                    }
                }
            }
        }
    }

    pub fn is_response(&self, id: usize) -> bool {
        self.http.get(&id).is_some_and(|side| side.response)
    }

    /// A saved exchange can contain just one side. Offer only a recorded partner.
    pub fn other_http_side(&self, project: &Project) -> Option<bool> {
        let Item::Http(id) = self.current()? else {
            return None;
        };
        let entry = project.entries.get(id)?;
        let response = !self.is_response(id);
        let message = if response {
            &entry.response
        } else {
            &entry.request
        };
        (!message.is_empty()).then_some(response)
    }

    pub fn show_response(&mut self, id: usize, response: bool) {
        if let Some(side) = self.http.get_mut(&id) {
            side.response = response;
            self.invalidate();
        }
    }

    /// When both rules matched, keep one row until its response has been reviewed.
    pub fn advance_to_response(&mut self) -> bool {
        let Some(Item::Http(id)) = self.current() else {
            return false;
        };
        let Some(side) = self.http.get_mut(&id) else {
            return false;
        };
        if !side.response_due || side.response {
            return false;
        }
        side.response_due = false;
        side.response = true;
        self.invalidate();
        true
    }

    pub fn add_frame(&mut self) -> usize {
        let id = self.next_frame;
        self.next_frame += 1;
        self.order.insert(Item::Frame(id));
        self.invalidate();
        id
    }

    pub fn select(&mut self, item: Item) -> bool {
        let Some(index) = self.order.get_index_of(&item) else {
            return false;
        };
        if self.selected != index {
            self.selected = index;
            self.invalidate();
        }
        true
    }

    /// An edited copy replaces its source in place, even when newer rows exist.
    pub fn replace_http(&mut self, id: usize, copy: usize) {
        if self.http.contains_key(&copy) {
            return;
        }
        if let Some((index, _)) = self.order.shift_remove_full(&Item::Http(id)) {
            if let Some(review) = self.http.remove(&id) {
                self.http.insert(copy, review);
            }
            self.order.shift_insert(index, Item::Http(copy));
            self.invalidate();
        }
    }

    pub fn finish(&mut self) -> Option<Item> {
        let item = self.order.shift_remove_index(self.selected)?;
        if let Item::Http(id) = item {
            self.http.remove(&id);
        }
        // The original implementation returns to the oldest held item after the active one disappears.
        self.selected = 0;
        self.invalidate();
        Some(item)
    }

    /// Commit a successful project save in one pass. Unedited rows keep their
    /// original order, selected message and request/response review state.
    pub fn finish_saved(&mut self, saved: &HashSet<Item>) {
        let selected = self.current();
        let before = self.order.len();
        self.order.retain(|item| !saved.contains(item));
        if self.order.len() == before {
            return;
        }
        self.http.retain(|id, _| !saved.contains(&Item::Http(*id)));
        self.selected = selected
            .and_then(|item| self.order.get_index_of(&item))
            .unwrap_or(0);
        self.invalidate();
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.http.clear();
        self.selected = 0;
        self.invalidate();
    }
}
