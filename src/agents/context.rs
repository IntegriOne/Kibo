//! Bounded project context assembled by native Chat from the user's selection.
use crate::Project;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const LIMIT: usize = 32;
pub const LOCAL_DRAFT_LIMIT: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Project,
    Http,
    WebSocket,
    Repeater,
    Intruder,
    Organizer,
}
pub const SCOPES: [(Scope, &str); 6] = [
    (Scope::Project, "Project counts"),
    (Scope::Http, "HTTP history"),
    (Scope::WebSocket, "WebSocket history"),
    (Scope::Repeater, "Repeater tabs"),
    (Scope::Intruder, "Intruder results"),
    (Scope::Organizer, "Organizer counts"),
];

#[derive(Default, Serialize)]
pub struct IntruderSummary {
    pub tabs: usize,
    pub runs: usize,
    pub result_rows: usize,
    pub archive_rows: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum Action {
    #[serde(rename = "repeater.open")]
    RepeaterOpen,
    #[serde(rename = "repeater.send_local")]
    RepeaterSend,
    #[serde(rename = "intruder.open")]
    IntruderOpen,
    #[serde(rename = "http.open")]
    HttpOpen,
    #[serde(rename = "websocket.open")]
    WebSocketOpen,
    #[serde(rename = "organizer.open")]
    OrganizerOpen,
    #[serde(rename = "project.open")]
    ProjectOpen,
    #[serde(rename = "http.check")]
    HttpCheck,
    #[serde(rename = "ai.review")]
    AiReview,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suggestion {
    api: u8,
    action: Action,
    #[serde(default)]
    tab: Option<usize>,
}

/// Navigation and network intents are limited to the snapshot the user shared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub action: Action,
    /// Zero-based index resolved from the one-based number shown in the snapshot.
    pub index: Option<usize>,
}

/// Exclusive upper bounds on the reviewed rows. This cursor belongs to the UI,
/// never to the model. Appending traffic does not shift older pages.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
    http: Option<usize>,
    ws: Option<(usize, usize)>,
    repeater: Option<usize>,
}

// Host-only state. These values are never serialized into the chat context.
#[derive(PartialEq, Eq)]
struct DraftIdentity {
    number: usize,
    websocket: bool,
    digest: Option<[u8; 32]>,
}

impl DraftIdentity {
    fn read(project: &Project, index: usize) -> Option<Self> {
        use sha2::{Digest, Sha256};
        let raw = project.drafts.get(index)?;
        let info = project.draft_info.get(index);
        let number = info.map_or(0, |i| i.number);
        let websocket = info.is_some_and(|i| i.websocket);
        let origin = info.and_then(|i| i.target_origin.as_deref()).unwrap_or("");
        let digest = (raw.len() <= LOCAL_DRAFT_LIMIT && origin.len() <= 1024).then(|| {
            let mut hash = Sha256::new();
            hash.update(raw.len().to_le_bytes());
            hash.update(raw.as_bytes());
            hash.update(origin.as_bytes());
            hash.finalize().into()
        });
        Some(Self {
            number,
            websocket,
            digest,
        })
    }
}

pub struct Snapshot {
    drafts: Vec<DraftIdentity>,
    cursor: Cursor,
    older_ws: Option<(usize, usize)>,
    json: String,
    scopes: Vec<Scope>,
    repeater: std::ops::Range<usize>,
    intruder_tabs: usize,
}

fn verb(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "OPTIONS" => "OPTIONS",
        "HEAD" => "HEAD",
        _ => "OTHER",
    }
}

impl Snapshot {
    /// Newest rows first. A bounded scan also protects the UI on very large projects.
    pub fn capture(
        project: &Project,
        scopes: &[Scope],
        intruder: IntruderSummary,
    ) -> Result<Self, &'static str> {
        Self::page(project, scopes, intruder, Cursor::default())
    }

    pub fn page(
        project: &Project,
        scopes: &[Scope],
        intruder: IntruderSummary,
        mut cursor: Cursor,
    ) -> Result<Self, &'static str> {
        if scopes.is_empty() {
            return Err("Select at least one data category.");
        }
        let mut doc = json!({"api": 1, "event": "review"});
        let n = project.entries.len();
        let tabs = project.drafts.len();
        let end = *cursor.repeater.get_or_insert(tabs);
        let repeater = end.saturating_sub(LIMIT)..end;
        let http_end = *cursor.http.get_or_insert(n);
        if (scopes.contains(&Scope::Repeater) && end > tabs)
            || (scopes.contains(&Scope::Http) && http_end > n)
        {
            return Err("History changed. Return to the latest page.");
        }
        let mut older_ws = None;
        if scopes.contains(&Scope::Project) {
            doc["project"] =
                json!({"entries":n,"issues":project.issues.len(),"tasks":project.tasks.len()});
        }
        if scopes.contains(&Scope::Http) {
            let rows: Vec<_> = project.entries[..http_end].iter().enumerate().rev().take(LIMIT).map(|(i,e)| {
                let at = crate::core::log_entry::local_instant(&e.time).map(|t| t.to_rfc3339());
                let size = e.response_bytes.unwrap_or_else(|| e.http_encoding[1].byte_len(&e.response));
                json!({
                    "row": i+1, "method": verb(&e.method), "status": e.status, "at": at,
                    "request_bytes": e.http_encoding[0].byte_len(&e.request), "response_bytes": size
                })
            }).collect();
            doc["http"] = json!({"total":n,"rows":rows,"has_older":http_end>LIMIT});
        }
        if scopes.contains(&Scope::WebSocket) {
            // The frame bound resumes within a single large connection. The row
            // bound also advances when an entire window has no frames.
            let (row_end, frame_end) = *cursor.ws.get_or_insert((n, usize::MAX));
            if row_end > n {
                return Err("History changed. Return to the latest page.");
            }
            let mut frames = Vec::with_capacity(LIMIT);
            let mut examined = 0;
            let first = row_end.saturating_sub(2048);
            older_ws = (first > 0).then_some((first, usize::MAX));
            'entries: for i in (first..row_end).rev() {
                let all = &project.entries[i].frames;
                let stop = if i + 1 == row_end {
                    frame_end.min(all.len())
                } else {
                    all.len()
                };
                examined += 1;
                for (j, f) in all[..stop].iter().enumerate().rev() {
                    if frames.len() == LIMIT {
                        older_ws = Some((i + 1, j + 1));
                        break 'entries;
                    }
                    let direction = crate::websocket::Direction::from_capture(&f.direction);
                    let at = f
                        .time
                        .filter(|t| t.is_finite())
                        .and_then(|t| DateTime::from_timestamp_millis((t * 1000.) as i64))
                        .map(|t| t.with_timezone(&Local).to_rfc3339());
                    frames.push(json!({
                        "row":i+1,"frame":j+1,"direction":direction,
                        "opcode":f.opcode,"at":at,"bytes":f.payload_len()
                    }));
                }
            }
            doc["websocket"] =
                json!({"entries_examined":examined,"frames":frames,"has_older":older_ws.is_some()});
        }
        if scopes.contains(&Scope::Repeater) {
            let rows: Vec<_> = repeater
                .clone()
                .rev()
                .map(|i| {
                    let raw = &project.drafts[i];
                    let socket = project.draft_info.get(i).is_some_and(|d| d.websocket);
                    let method = if socket {
                        "WS"
                    } else {
                        verb(
                            raw.get(..raw.len().min(16))
                                .and_then(|s| s.split_once(' '))
                                .map_or("", |p| p.0),
                        )
                    };
                    json!({"tab":i+1,"method":method,"bytes":raw.len()})
                })
                .collect();
            doc["repeater"] = json!({"total":tabs,"rows":rows,"has_older":repeater.start>0});
        }
        if scopes.contains(&Scope::Intruder) {
            doc["intruder"] = json!(intruder);
        }
        if scopes.contains(&Scope::Organizer) {
            doc["organizer"] = json!({"collections":project.organizer_collections.len(),"copies":project.organizer_copies.len()});
        }
        let json = doc.to_string();
        if json.len() > 65536 {
            return Err("Review document exceeds 64 KiB.");
        }
        let drafts = if scopes.contains(&Scope::Repeater) {
            repeater
                .clone()
                .filter_map(|index| DraftIdentity::read(project, index))
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            drafts,
            json,
            scopes: scopes.to_vec(),
            repeater,
            intruder_tabs: intruder.tabs,
            cursor,
            older_ws,
        })
    }

    /// A tab position is valid only for the same reviewed draft. Legacy projects
    /// without stable tab numbers require a bounded content digest.
    pub fn matches_draft(&self, project: &Project, index: usize, sending: bool) -> bool {
        let Some(offset) = index.checked_sub(self.repeater.start) else {
            return false;
        };
        let Some(old) = self.drafts.get(offset) else {
            return false;
        };
        if old.digest.is_none() && (sending || old.number == 0) {
            return false;
        }
        DraftIdentity::read(project, index).as_ref() == Some(old)
    }

    pub fn older(&self, scope: Scope) -> Option<Cursor> {
        if !self.scopes.contains(&scope) {
            return None;
        }
        let mut cursor = self.cursor;
        match scope {
            Scope::Http if cursor.http? > LIMIT => cursor.http = Some(cursor.http? - LIMIT),
            Scope::WebSocket => cursor.ws = Some(self.older_ws?),
            Scope::Repeater if self.repeater.start > 0 => {
                cursor.repeater = Some(self.repeater.start)
            }
            _ => return None,
        }
        Some(cursor)
    }

    pub fn json(&self) -> &str {
        &self.json
    }

    pub fn proposal(&self, output: &str) -> Option<Proposal> {
        let Suggestion { api, action, tab } = serde_json::from_str(output).ok()?;
        if api != 1 {
            return None;
        }
        let (scope, range) = match action {
            Action::RepeaterOpen | Action::RepeaterSend => {
                (Scope::Repeater, Some(self.repeater.clone()))
            }
            Action::IntruderOpen => (Scope::Intruder, Some(0..self.intruder_tabs)),
            Action::HttpOpen | Action::HttpCheck => (Scope::Http, None),
            Action::WebSocketOpen => (Scope::WebSocket, None),
            Action::OrganizerOpen => (Scope::Organizer, None),
            Action::ProjectOpen => (Scope::Project, None),
            Action::AiReview if tab.is_none() => {
                return Some(Proposal {
                    action,
                    index: None,
                });
            }
            _ => return None,
        };
        if !self.scopes.contains(&scope) {
            return None;
        }
        let index = match (range, tab) {
            (Some(range), Some(tab)) if range.contains(&tab.checked_sub(1)?) => Some(tab - 1),
            (None, None) => None,
            _ => return None,
        };
        Some(Proposal { action, index })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WebSocketFrame;
    #[test]
    fn changed_draft_with_same_size_or_target_is_no_longer_authorized() {
        let mut p = Project::default();
        p.push_draft("GET /one".into(), Default::default());
        p.push_draft("GET /one".into(), Default::default());
        let snapshot = Snapshot::capture(&p, &[Scope::Repeater], Default::default()).unwrap();
        assert!(snapshot.matches_draft(&p, 0, true));
        p.draft_info.swap(0, 1);
        assert!(!snapshot.matches_draft(&p, 0, false));
        p.draft_info.swap(0, 1);
        p.drafts[0] = "GET /two".into();
        assert!(!snapshot.matches_draft(&p, 0, true));
        p.drafts[0] = "GET /one".into();
        p.draft_info[0].target_origin = Some("http://localhost".into());
        assert!(!snapshot.matches_draft(&p, 0, true));
        assert!(!snapshot.matches_draft(&p, usize::MAX, false));
        p.drafts.clear();
        assert!(!snapshot.matches_draft(&p, 0, true));
    }

    #[test]
    fn older_pages_reach_sparse_history_and_resume_within_connections() {
        let mut p=Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":204}}]}}"#).unwrap();
        p.entries.resize(2049, p.entries[0].clone());
        p.entries[0].frames = vec![WebSocketFrame::default(); 65];
        p.drafts = vec![String::new(); 33];
        let scopes = [Scope::Http, Scope::Repeater, Scope::WebSocket];
        let read =
            |p: &Project, cursor| Snapshot::page(p, &scopes, Default::default(), cursor).unwrap();
        let data =
            |snap: &Snapshot| serde_json::from_str::<serde_json::Value>(snap.json()).unwrap();
        let first = read(&p, Cursor::default());
        assert_eq!(data(&first)["websocket"]["frames"], json!([]));
        let before = first.older(Scope::Http).unwrap();
        p.entries.push(p.entries.last().unwrap().clone());
        let http = read(&p, before);
        assert_eq!(data(&http)["http"]["rows"][0]["row"], 2017);
        let mut page = read(&p, http.older(Scope::Repeater).unwrap());
        assert_eq!(data(&page)["repeater"]["rows"][0]["tab"], 1);
        assert!(
            page.proposal(r#"{"api":1,"action":"repeater.open","tab":2}"#)
                .is_none()
        );
        let mut ids = Vec::new();
        while let Some(cursor) = page.older(Scope::WebSocket) {
            page = read(&p, cursor);
            for frame in data(&page)["websocket"]["frames"].as_array().unwrap() {
                ids.push(frame["frame"].as_u64().unwrap());
            }
            assert!(ids.len() <= 65);
        }
        assert_eq!(ids, (1..=65).rev().collect::<Vec<_>>());
        p.entries.clear();
        assert!(Snapshot::page(&p, &scopes, Default::default(), before).is_err());
    }

    #[test]
    fn metadata_excludes_user_content_and_respects_scope_and_bounds() {
        let mut project=Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://private.invalid/path?secret"},"response":{"status":200}}]}}"#).unwrap();
        let e = &mut project.entries[0];
        e.time = "secret".into();
        e.method = "secret".into();
        e.request = "Cookie: secret".into();
        e.response = "secret".into();
        e.frames.push(WebSocketFrame {
            direction: "secret".into(),
            data: "secret".into(),
            ..Default::default()
        });
        project.drafts = vec!["GET /secret HTTP/1.1".into(); 42];
        assert!(Snapshot::capture(&project, &[], Default::default()).is_err());
        let snap = Snapshot::capture(
            &project,
            &[Scope::Http, Scope::WebSocket, Scope::Repeater],
            Default::default(),
        )
        .unwrap();
        assert!(!snap.json().contains("secret") && !snap.json().contains("private"));
        let doc: serde_json::Value = serde_json::from_str(snap.json()).unwrap();
        assert!(doc.get("intruder").is_none() && doc.get("project").is_none());
        assert_eq!(doc["repeater"]["rows"].as_array().unwrap().len(), LIMIT);
        assert_eq!(doc["websocket"]["frames"][0]["bytes"], 6);
        assert_eq!(doc["http"]["rows"][0]["status"], 200);
        for invalid in [
            r#"{"api":1,"action":"repeater.open","tab":1}"#,
            r#"{"api":1,"action":"repeater.open","tab":0}"#,
            r#"{"api":1,"action":"intruder.open","tab":1}"#,
            r#"{"api":1,"action":"http.check","url":"http://invalid"}"#,
            r#"{"api":1,"action":"ai.review","prompt":"secret"}"#,
            r#"{"api":1,"action":"ai.review","action":"http.open"}"#,
            r#"{"api":2,"action":"http.open"}"#,
            r#"{"api":1,"action":"shell"}"#,
        ] {
            assert!(snap.proposal(invalid).is_none(), "{invalid}");
        }
        assert_eq!(
            snap.proposal(r#"{"api":1,"action":"repeater.open","tab":42}"#)
                .unwrap()
                .index,
            Some(41)
        );
    }
}
