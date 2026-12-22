//! An independent saved exchange from organizer.OrganizerItem.
use crate::{
    Annotation, Entry, Review,
    core::{http_message::HttpMessage, http_service::HttpService},
};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

pub const STATUSES: [&str; 5] = ["New", "In progress", "Postponed", "Done", "Ignored"];
pub const INBOX: &str = "Inbox";

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OrganizerItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    pub caption: String,
    pub collection: String,
    pub source_tool: String,
    pub status: String,
    pub notes: String,
    pub service: Option<HttpService>,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub time: SystemTime,
}

impl Default for OrganizerItem {
    fn default() -> Self {
        Self {
            transaction_id: None,
            caption: String::new(),
            collection: INBOX.into(),
            source_tool: String::new(),
            status: STATUSES[0].into(),
            notes: String::new(),
            service: None,
            request: None,
            response: None,
            time: SystemTime::now(),
        }
    }
}

impl OrganizerItem {
    pub fn new(
        service: Option<HttpService>,
        request: Option<HttpMessage>,
        response: Option<HttpMessage>,
        caption: impl Into<String>,
        tool: impl Into<String>,
    ) -> Self {
        Self {
            service,
            request,
            response,
            caption: caption.into(),
            source_tool: tool.into(),
            ..Self::default()
        }
    }
    pub fn status_label(&self) -> &str {
        let status = self.status.trim();
        if status.is_empty() || status.eq_ignore_ascii_case("todo") {
            return STATUSES[0];
        }
        STATUSES
            .into_iter()
            .find(|name| name.eq_ignore_ascii_case(status))
            .unwrap_or(status)
    }

    /// Strongly-typed [`Review`] representation of this item's status.
    pub fn review_status(&self) -> Review {
        Review::from_label(self.status_label())
    }

    /// Sets this item's status using the canonical [`Review`] enum label.
    pub fn set_review_status(&mut self, review: Review) {
        self.status = review.label().to_owned();
    }
    pub fn collection(&self) -> &str {
        if self.collection.trim().is_empty() {
            INBOX
        } else {
            &self.collection
        }
    }

    /// Moves this item to `collection`, normalizing blank names to Inbox while
    /// preserving its review status, notes, caption, source tool, and payloads.
    pub fn move_to_collection(&mut self, collection: &str) {
        let next = collection.trim();
        self.collection = if next.is_empty() {
            INBOX.to_owned()
        } else {
            next.to_owned()
        };
    }

    /// Projects a bookmarked `Entry` (with `annotation`) into an `OrganizerItem`.
    pub fn from_entry(entry: &Entry) -> Option<Self> {
        let ann = entry.annotation.as_ref()?;
        let collection = if ann.collection.trim().is_empty() {
            INBOX.to_owned()
        } else {
            ann.collection.trim().to_owned()
        };
        let source_tool = if ann.source_tool.trim().is_empty() {
            entry.source_tool().to_owned()
        } else {
            ann.source_tool.clone()
        };
        let service = entry.url.host_str().map(|host| {
            let secure = matches!(entry.url.scheme(), "https" | "wss");
            let port = entry
                .url
                .port_or_known_default()
                .unwrap_or(if secure { 443 } else { 80 });
            HttpService::new(host, port, secure)
        });
        let request = (!entry.request.is_empty())
            .then(|| HttpMessage::new(entry.recorded_http_bytes(false).into_owned()));
        let response = (!entry.response.is_empty())
            .then(|| HttpMessage::new(entry.recorded_http_bytes(true).into_owned()));
        let saved_at = [&ann.saved_at, &entry.time]
            .into_iter()
            .filter(|s| !s.is_empty())
            .find_map(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
            .map(SystemTime::from)
            .unwrap_or_else(SystemTime::now);
        Some(Self {
            transaction_id: entry.transaction_id.clone(),
            caption: ann.caption.clone(),
            collection,
            source_tool,
            status: ann.status.label().to_owned(),
            notes: ann.notes.clone(),
            service,
            request,
            response,
            time: saved_at,
        })
    }

    /// Converts this item's Organizer metadata into a Project `Annotation`.
    pub fn to_annotation(&self) -> Annotation {
        let saved_at = chrono::DateTime::<chrono::Local>::from(self.time).to_rfc3339();
        Annotation {
            source_tool: self.source_tool.clone(),
            saved_at,
            caption: self.caption.clone(),
            collection: self.collection().to_owned(),
            status: self.review_status(),
            notes: self.notes.clone(),
        }
    }

    /// Applies this item's collection, review status, notes, caption, and source onto `entry`.
    pub fn apply_to_entry(&self, entry: &mut Entry) {
        if entry.transaction_id.is_none() {
            entry.transaction_id = self.transaction_id.clone();
        }
        if entry.tool.is_none() && !self.source_tool.trim().is_empty() {
            entry.tool = Some(self.source_tool.clone());
        }
        entry.annotation = Some(self.to_annotation());
    }
    pub fn host(&self) -> &str {
        self.service.as_ref().map_or("", HttpService::host)
    }
    pub fn path(&self) -> String {
        self.request
            .as_ref()
            .map(HttpMessage::path)
            .unwrap_or_default()
    }
    pub fn query(&self) -> String {
        self.request
            .as_ref()
            .map(HttpMessage::query)
            .unwrap_or_default()
    }
}
