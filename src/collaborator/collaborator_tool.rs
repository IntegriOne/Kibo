//! Review previously saved CollaboratorTool interactions.
use crate::{Result, oast::interaction::Interaction};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;

const PROTOCOLS: [&str; 3] = ["HTTP", "DNS", "SMTP"];

#[derive(Deserialize)]
#[serde(untagged)]
enum ArchivePayload {
    Wrapped { interactions: Vec<Value> },
    List(Vec<Value>),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SavedInteraction {
    #[serde(alias = "protocol")]
    protocol: String,
    #[serde(alias = "full_id")]
    full_id: String,
    #[serde(alias = "remote_address", alias = "clientIp")]
    remote_address: String,
    timestamp: String,
    #[serde(alias = "raw_request")]
    raw_request: String,
    #[serde(alias = "raw_response")]
    raw_response: String,
    #[serde(alias = "query_type")]
    query_type: String,
    /// Explicit default `0` so missing archived timestamps never substitute import wall time.
    #[serde(alias = "received_at")]
    received_at: i64,
    comment: String,
}
impl SavedInteraction {
    fn into_model(self) -> (Interaction, String) {
        let model = Interaction {
            protocol: self.protocol,
            full_id: self.full_id,
            remote_address: self.remote_address,
            timestamp: self.timestamp,
            raw_request: self.raw_request,
            raw_response: self.raw_response,
            query_type: self.query_type,
            received_at: self.received_at,
        };
        (model, self.comment)
    }
}
struct Row {
    interaction: Interaction,
    number: String,
    time: String,
    instant: Option<DateTime<Utc>>,
    protocol: String,
    comment: String,
}
impl Row {
    fn new(index: usize, interaction: Interaction, comment: String) -> Self {
        let received = DateTime::<Utc>::from_timestamp_millis(interaction.received_at)
            .filter(|_| interaction.received_at > 0);
        let instant = received.or_else(|| {
            crate::core::log_entry::local_instant(&interaction.timestamp).map(|date| date.to_utc())
        });
        let time = instant
            .map(|date| {
                date.with_timezone(&chrono::Local)
                    .format("%Y-%b-%d %H:%M:%S%.3f %:z")
                    .to_string()
            })
            .unwrap_or_else(|| interaction.timestamp.clone());
        Self {
            number: (index + 1).to_string(),
            time,
            instant,
            protocol: interaction.protocol.to_uppercase(),
            interaction,
            comment,
        }
    }
    fn columns(&self) -> [&str; 6] {
        [
            &self.number,
            &self.time,
            &self.protocol,
            &self.interaction.full_id,
            &self.interaction.remote_address,
            &self.comment,
        ]
    }
    fn matches(&self, enabled: [bool; 3], query: &str) -> bool {
        if enabled.contains(&true)
            && PROTOCOLS
                .iter()
                .position(|&p| p == self.protocol)
                .is_some_and(|i| !enabled[i])
        {
            return false;
        }
        query.is_empty()
            || self
                .columns()
                .iter()
                .any(|s| s.to_lowercase().contains(query))
    }
}

#[derive(Default)]
pub struct CollaboratorTool {
    rows: Vec<Row>,
    visible: Vec<usize>,
    unread: usize,
    selected: Option<usize>,
    tab: usize,
    enabled: [bool; 3],
    search: String,
    sort: usize,
    ascending: bool,
    error: Option<String>,
}
impl CollaboratorTool {
    pub fn unread(&self) -> usize {
        self.unread
    }
    pub fn selected(&self) -> Option<&Interaction> {
        self.selected
            .and_then(|index| self.rows.get(index))
            .map(|row| &row.interaction)
    }
    pub fn import_archive(&mut self, bytes: &[u8]) -> Result<usize> {
        let raw_items = match serde_json::from_slice::<ArchivePayload>(bytes)? {
            ArchivePayload::Wrapped { interactions } => interactions,
            ArchivePayload::List(items) => items,
        };
        let mut parsed = Vec::with_capacity(raw_items.len());
        for (idx, item) in raw_items.into_iter().enumerate() {
            let row: SavedInteraction = serde_json::from_value(item)?;
            if row.protocol.trim().is_empty() {
                return Err(format!("Interaction #{} has no protocol", idx + 1).into());
            }
            parsed.push(row.into_model());
        }
        let count = parsed.len();
        self.add_with_comments(parsed);
        self.error = None;
        Ok(count)
    }
    pub fn add(&mut self, items: impl IntoIterator<Item = Interaction>) {
        self.add_with_comments(items.into_iter().map(|i| (i, String::new())));
    }
    pub fn add_with_comments(&mut self, items: impl IntoIterator<Item = (Interaction, String)>) {
        for (item, comment) in items {
            self.rows.push(Row::new(self.rows.len(), item, comment));
            self.unread += 1;
        }
        self.refresh();
    }
    pub fn clear(&mut self) {
        self.rows.clear();
        self.visible.clear();
        self.unread = 0;
        self.selected = None;
        self.tab = 0;
        self.error = None;
    }
    fn refresh(&mut self) {
        let query = self.search.trim().to_lowercase();
        self.visible.clear();
        let rows = &self.rows;
        self.visible
            .extend((0..rows.len()).filter(|&idx| rows[idx].matches(self.enabled, &query)));
        if self
            .selected
            .is_some_and(|idx| !self.visible.contains(&idx))
        {
            self.selected = None;
            self.tab = 0;
        }
        let column = self.sort;
        let ascending = self.ascending;
        self.visible.sort_by(|&a, &b| {
            use std::cmp::Ordering;
            let order = match column {
                0 => a.cmp(&b),
                1 => match (rows[a].instant, rows[b].instant) {
                    (Some(left), Some(right)) => left.cmp(&right),
                    (Some(_), None) => return Ordering::Less,
                    (None, Some(_)) => return Ordering::Greater,
                    (None, None) => Ordering::Equal,
                },
                _ => rows[a].columns()[column].cmp(rows[b].columns()[column]),
            };
            if ascending { order } else { order.reverse() }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_interaction_time_sort_uses_instants_not_display_strings() {
        let mut tool = CollaboratorTool::default();
        tool.import_archive(
            br#"[
                {"protocol":"DNS","fullId":"march.example","receivedAt":1772323200000},
                {"protocol":"DNS","fullId":"february.example","receivedAt":1769904000000},
                {"protocol":"DNS","fullId":"offset.example","timestamp":"2026-03-01T01:00:00+03:00"},
                {"protocol":"DNS","fullId":"unknown.example"}
            ]"#,
        )
        .unwrap();
        tool.sort = 1;
        tool.ascending = true;
        tool.refresh();
        assert_eq!(tool.visible, [1, 2, 0, 3]);
        tool.ascending = false;
        tool.refresh();
        assert_eq!(tool.visible, [0, 2, 1, 3]);
        assert_eq!(tool.unread(), 4);
    }

    #[test]
    fn collaborator_tool_imports_archives_and_tracks_unread() {
        let mut tool = CollaboratorTool::default();
        let json = br#"{"interactions":[
            {"protocol":"DNS","fullId":"a.oast.test","remoteAddress":"1.2.3.4","timestamp":"2026-01-01T00:00:00Z","queryType":"A"},
            {"protocol":"HTTP","fullId":"b.oast.test","remoteAddress":"5.6.7.8","timestamp":"2026-01-01T00:00:01Z","rawRequest":"GET / HTTP/1.1"}
        ]}"#;
        let imported = tool.import_archive(json).unwrap();
        assert_eq!(imported, 2);
        assert_eq!(tool.unread(), 2);
        assert!(tool.selected().is_none());
        tool.clear();
        assert_eq!(tool.unread(), 0);
    }
}
