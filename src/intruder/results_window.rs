//! Local review of previously saved rows from ResultsWindow.
pub use super::attack_file::Cell;
use super::attack_filter::{ArchivedRow, AttackFilter};
use crate::{
    core::{bytes::latin1, http_message::HttpMessage, http_service::HttpService},
    report::export::csv,
};
use serde::{Deserialize, Serialize};

const COLUMNS: [&str; 11] = [
    "Request",
    "Payload",
    "Status code",
    "Time of day",
    "Response received",
    "Response completed",
    "Error",
    "Timeout",
    "Length",
    "Cookies",
    "Comment",
];

pub struct SavedResult {
    pub number: i32,
    pub payload: Option<String>,
    pub service: Option<HttpService>,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub status: i32,
    pub length: i64,
    pub millis: i64,
    pub sent_at: i64,
    pub first_byte: i64,
    pub error: String,
    pub extra: Vec<Cell>,
    pub comment: String,
    pub highlight: Option<[u8; 4]>,
}
impl SavedResult {
    fn as_row(&self) -> ArchivedRow<'_> {
        ArchivedRow {
            status: self.status,
            payload: self.payload.as_deref(),
            request: self.request.as_ref().map(HttpMessage::raw),
            response: self.response.as_ref().map(HttpMessage::raw),
            comment: Some(&self.comment),
            highlighted: self.highlight.is_some(),
        }
    }
    fn cells(&self, count: usize) -> Vec<Cell> {
        let failed = !self.error.is_empty();
        let timeout = failed
            && self
                .error
                .as_bytes()
                .windows(9)
                .any(|w| w.eq_ignore_ascii_case(b"timed out"));
        let timed = |value| {
            if self.response.is_some() {
                Cell::Number(value)
            } else {
                Cell::Empty
            }
        };
        let first = if self.first_byte < 0 {
            self.millis
        } else {
            self.first_byte.min(self.millis)
        };
        let time = if self.sent_at > 0 {
            Cell::Text(time_of_day(self.sent_at))
        } else {
            Cell::Empty
        };
        let mut cells = vec![
            Cell::Number(i64::from(self.number)),
            self.payload.clone().map_or(Cell::Empty, Cell::Text),
            if self.status > 0 {
                Cell::Number(i64::from(self.status))
            } else {
                Cell::Empty
            },
            time,
            timed(first),
            timed(self.millis),
            Cell::Flag(failed && !timeout),
            Cell::Flag(timeout),
            timed(self.length),
            Cell::Text(cookie_names(self.response.as_ref())),
            Cell::Text(self.comment.clone()),
        ];
        cells.extend(
            self.extra
                .iter()
                .take(count.saturating_sub(COLUMNS.len()))
                .cloned(),
        );
        cells.resize(count, Cell::Empty);
        cells
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAnnotation {
    pub number: i32,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub highlight: Option<[u8; 4]>,
    #[serde(default)]
    pub extra: Vec<Cell>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveState {
    pub extra_columns: Vec<String>,
    pub annotations: Vec<SavedAnnotation>,
}

// The optional cookie column and CSV show names only. The archived bytes are unchanged.
fn cookie_names(response: Option<&HttpMessage>) -> String {
    let Some(response) = response else {
        return String::new();
    };
    let bytes = response.raw();
    let header = latin1(&bytes[..bytes.len().min(65536)]);
    header
        .lines()
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("set-cookie") {
                return None;
            }
            let (key, _) = value.split_once('=')?;
            Some(key.trim())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

struct Row {
    source: SavedResult,
    cells: Vec<Cell>,
}
pub struct ResultsWindow {
    columns: Vec<String>,
    shown: Vec<bool>,
    rows: Vec<Row>,
    visible: Vec<usize>,
    filter: AttackFilter,
    sort: usize,
    ascending: bool,
    selected: Option<usize>,
}
fn default_columns(count: usize) -> Vec<bool> {
    (0..count).map(|i| !matches!(i, 3 | 5 | 9)).collect()
}
impl ResultsWindow {
    pub fn from_archive(
        extra_names: Vec<String>,
        records: Vec<SavedResult>,
        import: &AttackFilter,
    ) -> Self {
        let mut columns = COLUMNS.map(String::from).to_vec();
        columns.extend(extra_names);
        let prepared = import.prepare();
        let rows = records
            .into_iter()
            .filter(|record| prepared.accepts(&record.as_row()))
            .map(|source| Row {
                cells: source.cells(columns.len()),
                source,
            })
            .collect();
        let mut view = Self {
            shown: default_columns(columns.len()),
            columns,
            rows,
            visible: Vec::new(),
            filter: AttackFilter::default(),
            sort: 0,
            ascending: false,
            selected: None,
        };
        view.refresh();
        view
    }
    fn refresh(&mut self) {
        let prepared = self.filter.prepare();
        let rows = &self.rows;
        self.visible.clear();
        self.visible
            .extend((0..rows.len()).filter(|&i| prepared.accepts(&rows[i].source.as_row())));
        let column = self.sort;
        self.visible.sort_by(|&a, &b| {
            let ca = rows[a].cells.get(column).unwrap_or(&Cell::Empty);
            let cb = rows[b].cells.get(column).unwrap_or(&Cell::Empty);
            let order = ca.cmp(cb);
            if self.ascending {
                order
            } else {
                order.reverse()
            }
        });
        if self.selected.is_some_and(|i| !self.visible.contains(&i)) {
            self.selected = None;
        }
    }
    /// Legacy exports every retained row in model order, including hidden columns.
    pub fn format_csv(&self) -> String {
        let mut text = self
            .columns
            .iter()
            .map(|name| csv(name))
            .collect::<Vec<_>>()
            .join(",");
        text.push('\n');
        for row in &self.rows {
            for (index, cell) in row.cells.iter().enumerate() {
                if index != 0 {
                    text.push(',');
                }
                text.push_str(&cell.export_csv());
            }
            text.push('\n');
        }
        text
    }
    pub fn results(&self) -> impl Iterator<Item = &SavedResult> {
        self.rows.iter().map(|row| &row.source)
    }
    pub fn export_annotations(&self) -> ArchiveState {
        let extra_columns = self
            .columns
            .get(COLUMNS.len()..)
            .map(|slice| slice.to_vec())
            .unwrap_or_default();
        let annotations = self
            .rows
            .iter()
            .map(|row| SavedAnnotation {
                number: row.source.number,
                comment: row.source.comment.clone(),
                highlight: row.source.highlight,
                extra: row.source.extra.clone(),
            })
            .collect();
        ArchiveState {
            extra_columns,
            annotations,
        }
    }
    /// Reapply local comments, highlights and typed extra columns onto a freshly reloaded archive
    /// without mutating the source file on disk.
    pub fn reload_with_annotations(
        &mut self,
        extra_names: Vec<String>,
        records: Vec<SavedResult>,
        import: &AttackFilter,
    ) {
        let prev = self.export_annotations();
        let view_filter = self.filter.clone();
        let sort = self.sort;
        let ascending = self.ascending;
        let mut next = Self::from_archive(extra_names, records, import);
        next.apply_annotations(&prev);
        next.filter = view_filter;
        next.sort = sort.min(next.columns.len().saturating_sub(1));
        next.ascending = ascending;
        next.refresh();
        *self = next;
    }
    pub fn apply_annotations(&mut self, saved: &ArchiveState) {
        for name in &saved.extra_columns {
            if !self.columns.contains(name) {
                self.columns.push(name.clone());
                self.shown.push(true);
            }
        }
        let col_count = self.columns.len();
        for ann in &saved.annotations {
            if let Some(row) = self.rows.iter_mut().find(|r| r.source.number == ann.number) {
                row.source.comment.clone_from(&ann.comment);
                row.source.highlight = ann.highlight;
                row.source.extra.clone_from(&ann.extra);
                row.cells = row.source.cells(col_count);
            }
        }
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result(number: i32, payload: &str) -> SavedResult {
        SavedResult {
            number,
            payload: Some(payload.into()),
            service: Some(HttpService::new("app.test", 443, true)),
            request: Some(HttpMessage::new(b"GET / HTTP/1.1\r\n\r\n".to_vec())),
            response: Some(HttpMessage::new(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret123; Path=/\r\n\r\nok".to_vec(),
            )),
            status: 200,
            length: 2,
            millis: 15,
            sent_at: 1_700_000_000_000,
            first_byte: 5,
            error: String::new(),
            extra: vec![Cell::Flag(true)],
            comment: "initial".into(),
            highlight: Some([220, 165, 50, 255]),
        }
    }

    #[test]
    fn results_window_exports_cookie_names_only_and_preserves_annotations_on_reload() {
        let filter = AttackFilter::default();
        let mut win = ResultsWindow::from_archive(
            vec!["Match".into()],
            vec![sample_result(1, "admin")],
            &filter,
        );
        let csv_text = win.format_csv();
        assert!(csv_text.contains("sid"));
        assert!(!csv_text.contains("secret123"));

        let mut fresh = sample_result(1, "admin");
        fresh.comment.clear();
        fresh.highlight = None;
        win.reload_with_annotations(vec!["Match".into()], vec![fresh], &filter);
        let kept = win.results().next().unwrap();
        assert_eq!(kept.comment, "initial");
        assert_eq!(kept.highlight, Some([220, 165, 50, 255]));
    }
}

/// The time of day a request went out, as the results table shows it.
pub fn time_of_day(sent_at: i64) -> String {
    if sent_at <= 0 {
        return String::new();
    }
    chrono::DateTime::from_timestamp_millis(sent_at)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%H:%M:%S %-d %b %Y")
                .to_string()
        })
        .unwrap_or_default()
}

/// The cookies a response sets, as name=value pairs.
pub fn cookies(response: Option<&HttpMessage>) -> String {
    let Some(response) = response else {
        return String::new();
    };
    let raw = response.raw();
    let head = latin1(&raw[..raw.len().min(65536)]);
    let mut out = String::new();
    for line in head.lines() {
        if line.is_empty() {
            break;
        }
        if !line[..line.len().min(11)].eq_ignore_ascii_case("Set-Cookie:") {
            continue;
        }
        let pair = line[11..].trim();
        let pair = pair.split(';').next().unwrap_or(pair).trim();
        if pair.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(pair);
    }
    out
}
