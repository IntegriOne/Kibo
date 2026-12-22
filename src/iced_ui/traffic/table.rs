//! History tables sort indices so the original capture and row identities stay intact.
mod custom;
use super::{App, Event, M, Tab, View, organizer};
use crate::widgets::*;
pub use custom::Action;
pub(super) use custom::Editor;
use iced::{
    Fill, Length,
    widget::{container, pick_list, row, space},
};
use kibo::Entry;
use std::{collections::BTreeSet, sync::LazyLock};
use url::Position;

// Range endpoints are capture IDs. Ranges follow the displayed order after sorting.
pub(crate) fn select_rows<T: Copy + Ord>(
    order: &[T],
    id: T,
    modifiers: iced::keyboard::Modifiers,
    anchor: &mut Option<T>,
    selection: &mut BTreeSet<T>,
) -> Option<T> {
    let range = modifiers
        .shift()
        .then_some(*anchor)
        .flatten()
        .and_then(|start| {
            Some((
                order.iter().position(|&i| i == start)?,
                order.iter().position(|&i| i == id)?,
            ))
        });
    if !modifiers.command() {
        selection.clear();
    }
    if let Some((a, b)) = range {
        selection.extend(&order[a.min(b)..=a.max(b)]);
    } else {
        if !selection.insert(id) {
            selection.remove(&id);
        }
        *anchor = Some(id);
    }
    if selection.contains(&id) {
        Some(id)
    } else {
        selection.first().copied()
    }
}

fn page_title(e: &Entry) -> String {
    static TITLE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?is)<title(?:\s[^>]*)?>(.*?)</title\s*>").unwrap());
    let Some((_, body)) = e
        .response
        .split_once("\r\n\r\n")
        .or_else(|| e.response.split_once("\n\n"))
    else {
        return String::new();
    };
    if let Some(kind) = e.response_media_type()
        && !kind.eq_ignore_ascii_case("text/html")
        && !kind.eq_ignore_ascii_case("application/xhtml+xml")
    {
        return String::new();
    }
    let sample = &body[..body.floor_char_boundary(body.len().min(64 * 1024))];
    let Some(found) = TITLE.captures(sample) else {
        return String::new();
    };
    let value = &found[1];
    html_escape::decode_html_entities(&value[..value.floor_char_boundary(value.len().min(1024))])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Field {
    #[default]
    Number,
    Time,
    Tool,
    Method,
    Host,
    Path,
    Query,
    Count,
    Status,
    Size,
    Duration,
    Comment,
    HasParams,
    Mime,
    Origin,
    Url,
    Title,
    Notes,
    SavedAt,
    ReviewStatus,
    Source,
    BodySize,
    Edited,
    Extension,
    Tls,
    Ip,
    Cookies,
    ListenerPort,
    Custom(usize),
}
use Field::*;

type Column = (&'static str, Field, u16);
const PROXY: &[Column] = &[
    ("#", Number, 40),
    ("Host", Origin, 172),
    ("Method", Method, 54),
    ("URL", Url, 206),
    ("Params", HasParams, 54),
    ("Edited", Edited, 54),
    ("Status code", Status, 82),
    ("Length", Size, 56),
    ("MIME type", Mime, 68),
    ("Extension", Extension, 68),
    ("Title", Title, 137),
    ("Notes", Notes, 103),
    ("TLS", Tls, 40),
    ("IP", Ip, 109),
    ("Cookies", Cookies, 109),
    ("Time", Time, 133),
    ("Listener port", ListenerPort, 97),
    ("Start response timer", Duration, 148),
];
const HISTORY: &[Column] = &[
    ("#", Number, 5),
    ("Time", Time, 12),
    ("Tool", Tool, 6),
    ("Method", Method, 5),
    ("Host", Host, 12),
    ("Path", Path, 12),
    ("Query", Query, 12),
    ("Param count", Count, 8),
    ("Status code", Status, 7),
    ("Length", Size, 5),
    ("Start response timer", Duration, 11),
    ("Comment", Comment, 9),
];
const SITES: &[Column] = &[
    ("Host", Origin, 15),
    ("Method", Method, 7),
    ("URL", Url, 16),
    ("Params", HasParams, 7),
    ("Status code", Status, 10),
    ("Length", Size, 7),
    ("MIME type", Mime, 10),
    ("Title", Title, 15),
    ("Notes", Notes, 14),
    ("Time requested", Time, 12),
];
const ORGANIZER: &[Column] = &[
    ("#", Number, 5),
    ("Time", SavedAt, 15),
    ("Status", ReviewStatus, 13),
    ("Tool", Source, 8),
    ("Method", Method, 7),
    ("Host", Host, 14),
    ("Path", Path, 16),
    ("Query", Query, 12),
    ("Param count", Count, 9),
    ("Status code", Status, 9),
    ("Length", BodySize, 7),
    ("Notes", Notes, 16),
];
fn columns(tab: Tab) -> &'static [Column] {
    match tab {
        Tab::Proxy => PROXY,
        Tab::Target => SITES,
        Tab::Organizer => ORGANIZER,
        _ => HISTORY,
    }
}
fn body_size(e: &Entry) -> usize {
    e.response
        .split_once("\r\n\r\n")
        .or_else(|| e.response.split_once("\n\n"))
        .map_or(0, |(_, body)| body.len())
}
fn response_timer(entry: &Entry) -> Option<f64> {
    entry.duration_ms.filter(|ms| ms.is_finite() && *ms > 0.)
}

pub(super) use kibo::core::log_entry::display_time;

impl Field {
    fn text(self, e: &Entry) -> &str {
        match self {
            Time => &e.time,
            SavedAt => e
                .annotation
                .as_ref()
                .map(|a| a.saved_at.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&e.time),
            Source => e.annotation.as_ref().map_or("", organizer::source),
            ReviewStatus => e
                .annotation
                .as_ref()
                .map_or("", |a| organizer::status(a.status)),
            Tool => e.source_tool(),
            Method => &e.method,
            Host => e.url.host_str().unwrap_or(""),
            Path => e.url.path(),
            Url => &e.url[Position::BeforePath..Position::AfterQuery],
            Notes => e.annotation.as_ref().map_or("", |a| &a.notes),
            Query => e.url.query().unwrap_or(""),
            Comment => e.annotation.as_ref().map_or("", |a| {
                if a.notes.is_empty() {
                    &a.caption
                } else {
                    &a.notes
                }
            }),
            HasParams => {
                if e.has_parameters() {
                    "✓"
                } else {
                    ""
                }
            }
            Extension => e.file_extension(),
            Tls if matches!(e.url.scheme(), "https" | "wss") => "✓",
            Edited if e.edited == Some(true) => "✓",
            Mime => e.response_media_type().unwrap_or(""),
            _ => "",
        }
    }

    pub(super) fn display(self, index: usize, e: &Entry) -> String {
        match self {
            Ip => e.server_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            ListenerPort => e
                .listener_port
                .map(|port| port.to_string())
                .unwrap_or_default(),
            Cookies => e
                .response
                .lines()
                .take_while(|s| !s.is_empty())
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if !name.eq_ignore_ascii_case("set-cookie") {
                        return None;
                    }
                    let (cookie, _) = value.split_once('=')?;
                    let cookie = cookie.trim();
                    (!cookie.is_empty()).then_some(cookie)
                })
                .collect::<Vec<_>>()
                .join("; "),
            Number => (index + 1).to_string(),
            Time | SavedAt => display_time(self.text(e)),
            BodySize => {
                if e.response.is_empty() {
                    String::new()
                } else {
                    body_size(e).to_string()
                }
            }
            Origin => e.origin(),
            Title => page_title(e),
            Mime => {
                let mime = self.text(e);
                match mime.to_ascii_lowercase().as_str() {
                    "text/html" | "application/xhtml+xml" => "HTML".into(),
                    "application/json" => "JSON".into(),
                    "text/css" => "CSS".into(),
                    "application/xml" | "text/xml" => "XML".into(),
                    "text/javascript" | "application/javascript" => "Script".into(),
                    _ => mime.into(),
                }
            }
            Count => e.url.query_pairs().count().to_string(),
            Status if e.status != 0 => e.status.to_string(),
            Status if e.is_waiting() => "Waiting".into(),
            Size if e.status == 0 => String::new(),
            Size => e.response_len().to_string(),
            Duration => match response_timer(e) {
                Some(ms) if ms < 0.1 => "<0.1 ms".into(),
                Some(ms) => format!("{ms:.1} ms"),
                None => String::new(),
            },
            _ => self.text(e).to_owned(),
        }
    }
}

#[derive(Default)]
pub struct Order {
    hidden: Vec<Field>,
    positions: Vec<usize>,
    widths: Vec<(Field, f32)>,
    custom: Vec<custom::Column>,
    field: Field,
    ascending: bool,
}

pub(super) const MIN_COL_WIDTH: f32 = 36.;
pub(super) const MAX_COL_WIDTH: f32 = 1600.;

impl Order {
    pub fn select(&mut self, field: Field) {
        self.ascending = self.field != field || !self.ascending;
        self.field = field;
    }

    pub(super) fn sorting(&self) -> Sorting {
        Sorting {
            field: self.field,
            ascending: self.ascending,
            custom: match self.field {
                Custom(i) => self.custom.get(i).and_then(|c| c.expr.clone()),
                _ => None,
            },
        }
    }

    pub fn sort(&self, rows: &mut [usize], entries: &[Entry]) {
        if self.field == Number {
            if self.ascending {
                rows.reverse();
            }
            return;
        }
        let sorting = self.sorting();
        rows.sort_by_cached_key(|&i| sorting.rank(i, &entries[i]));
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct Sorting {
    field: Field,
    ascending: bool,
    custom: Option<custom::Expression>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Numeric(usize),
    Duration(u64),
    Text(String),
    Time(Option<chrono::DateTime<chrono::Local>>, String),
    Address(Option<std::net::IpAddr>),
    Custom(custom::Value),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank(Direction);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Direction {
    Asc(Value),
    Desc(std::cmp::Reverse<Value>),
}

impl Sorting {
    pub(super) fn uses_annotation(&self) -> bool {
        matches!(
            self.field,
            Comment | Notes | SavedAt | ReviewStatus | Source
        )
    }

    pub(super) fn rank(&self, index: usize, entry: &Entry) -> Rank {
        let value = match self.field {
            Number => Value::Numeric(index),
            Custom(_) => Value::Custom(
                self.custom
                    .as_ref()
                    .map_or(custom::Value::Empty, |c| c.read(entry)),
            ),
            Time | SavedAt => {
                let raw = self.field.text(entry);
                match kibo::core::log_entry::local_instant(raw) {
                    Some(time) => Value::Time(Some(time), String::new()),
                    None => Value::Time(None, raw.to_owned()),
                }
            }
            Origin | Title | Cookies | HasParams => Value::Text(self.field.display(index, entry)),
            BodySize => Value::Numeric(body_size(entry)),
            Count => Value::Numeric(entry.url.query_pairs().count()),
            Ip => Value::Address(entry.server_ip),
            ListenerPort => Value::Numeric(entry.listener_port.map_or(0, |p| usize::from(p) + 1)),
            Status => Value::Numeric(usize::from(entry.status)),
            Size => Value::Numeric(entry.response_len()),
            // Valid timers are positive finite floats. Their bit order is numeric.
            Duration => Value::Duration(response_timer(entry).map_or(0, f64::to_bits)),
            field => Value::Text(field.text(entry).to_owned()),
        };
        Rank(if self.ascending {
            Direction::Asc(value)
        } else {
            Direction::Desc(std::cmp::Reverse(value))
        })
    }
}

pub(super) fn sort_header(
    name: &str,
    width: Length,
    ascending: Option<bool>,
    action: M,
) -> View<'static> {
    let mut caption = row![cell(name.to_owned(), 1, 26)].align_y(iced::Center);
    if let Some(asc) = ascending {
        caption = caption
            .push(label(if asc { "▲" } else { "▼" }).size(10))
            .push(space().width(4));
    }
    control(
        caption,
        action,
        if ascending.is_some() { SELECTED } else { HEAD },
    )
    .padding(0)
    .width(width)
    .into()
}

impl Order {
    fn all(&self, tab: Tab) -> impl Iterator<Item = (&str, Field, u16)> {
        let weight = if tab == Tab::Proxy { 142 } else { 13 };
        let original = columns(tab);
        (0..original.len() + self.custom.len()).map(move |i| {
            let position = self.positions.get(i).copied().unwrap_or(i);
            if let Some(&col) = original.get(position) {
                col
            } else {
                let id = position - original.len();
                (self.custom[id].definition.name.as_str(), Custom(id), weight)
            }
        })
    }

    fn visible(&self, tab: Tab) -> impl Iterator<Item = (&str, Field, u16)> {
        self.all(tab)
            .filter(|(_, field, _)| !self.hidden.contains(field))
    }

    pub(super) fn restore(&mut self) {
        self.positions.clear();
        self.widths.clear();
        self.hidden = (0..self.custom.len()).map(Custom).collect();
        self.field = Number;
        self.ascending = false;
    }

    pub fn set_width(&mut self, field: Field, width: Option<f32>) {
        match width {
            Some(w) if w.is_finite() => {
                let clamped = w.clamp(MIN_COL_WIDTH, MAX_COL_WIDTH);
                if let Some((_, existing)) = self.widths.iter_mut().find(|(f, _)| *f == field) {
                    *existing = clamped;
                } else {
                    self.widths.push((field, clamped));
                }
            }
            _ => self.widths.retain(|(f, _)| *f != field),
        }
    }

    fn column_widths(&self, tab: Tab, available: f32) -> Vec<(String, Field, u16, f32)> {
        let visible: Vec<_> = self
            .visible(tab)
            .map(|(name, field, weight)| (name.to_owned(), field, weight))
            .collect();
        let gaps = visible.len() as f32 * super::split::COL_GAP;
        let default_total = (self.min_width(tab).max(available) - gaps).max(0.);
        let weight_sum = visible
            .iter()
            .map(|(_, _, w)| f32::from(*w))
            .sum::<f32>()
            .max(1.);
        visible
            .into_iter()
            .map(|(name, field, weight)| {
                let default_px =
                    (default_total * f32::from(weight) / weight_sum).max(MIN_COL_WIDTH);
                let px = self
                    .widths
                    .iter()
                    .find_map(|&(f, w)| (f == field).then_some(w))
                    .unwrap_or(default_px);
                (name, field, weight, px)
            })
            .collect()
    }

    pub fn total_width(&self, tab: Tab, available: f32) -> f32 {
        if self.widths.is_empty() {
            self.min_width(tab)
        } else {
            self.column_widths(tab, available)
                .iter()
                .map(|(_, _, _, px)| *px + super::split::COL_GAP)
                .sum()
        }
    }

    pub fn show(&mut self, tab: Tab, field: Field, on: bool) {
        if on {
            self.hidden.retain(|&f| f != field);
        } else if self.visible(tab).count() > 1 && self.visible(tab).any(|(_, f, _)| f == field) {
            self.hidden.push(field);
            if field == self.field {
                self.field = Number;
                self.ascending = false;
            }
        }
    }
    pub fn min_width(&self, tab: Tab) -> f32 {
        let base = match tab {
            Tab::Proxy => 1840.,
            Tab::Target => 920.,
            Tab::Organizer => 1220.,
            _ => 1190.,
        };
        let total = columns(tab).iter().map(|c| f32::from(c.2)).sum::<f32>();
        base * self.visible(tab).map(|c| f32::from(c.2)).sum::<f32>() / total
    }
    pub fn header(&self, tab: Tab, available: f32) -> View<'static> {
        let custom = !self.widths.is_empty();
        let mut line = row![];
        for (name, field, weight, px) in self.column_widths(tab, available) {
            let col_w = if custom {
                Length::Fixed(px)
            } else {
                Length::FillPortion(weight)
            };
            if tab == Tab::Proxy {
                let direction = (field == self.field).then_some(self.ascending);
                let header = sort_header(&name, col_w, direction, M::Traffic(Event::Sort(field)));
                line = line
                    .push(header)
                    .push(super::split::column_divider(px, move |w| {
                        M::Traffic(Event::ResizeColumn(field, w))
                    }));
                continue;
            }
            let mark = if field != self.field {
                ""
            } else if self.ascending {
                "  ⌃"
            } else {
                "  ⌄"
            };
            let caption = cell(format!("{name}{mark}"), 1, 26).width(Fill);
            if field == Tool {
                line = line.push(caption.width(col_w));
            } else {
                line = line.push(
                    control(caption, M::Traffic(Event::Sort(field)), HEAD)
                        .padding(0)
                        .width(col_w),
                );
            }
            line = line.push(super::split::column_divider(px, move |w| {
                M::Traffic(Event::ResizeColumn(field, w))
            }));
        }
        paper(line.height(26), HEAD).width(Fill).into()
    }
    pub fn values(
        &self,
        tab: Tab,
        index: usize,
        entry: &Entry,
        selected: bool,
        available: f32,
    ) -> View<'static> {
        let custom = !self.widths.is_empty();
        let mut row = row![].align_y(iced::Center);
        for (_, field, weight, px) in self.column_widths(tab, available) {
            let col_w = if custom {
                Length::Fixed(px)
            } else {
                Length::FillPortion(weight)
            };
            if field == ReviewStatus
                && let Some(a) = entry.annotation.as_ref()
            {
                let names = super::REVIEW.map(|(s, _)| s);
                let selector = pick_list(names, Some(organizer::status(a.status)), move |value| {
                    let i = names.iter().position(|&s| s == value).unwrap_or_default();
                    M::Traffic(Event::Review(index, i))
                })
                .text_size(12)
                .padding([2, 4])
                .width(Fill);
                row = row.push(container(selector).width(col_w).clip(true));
            } else if tab == Tab::Organizer && selected && field == Notes {
                let value = Notes.text(entry);
                let content: View = if value.contains(['\r', '\n']) {
                    // Keep the full note intact when the cell only shows its first line.
                    iced::widget::mouse_area(
                        cell(value.lines().next().unwrap_or_default().to_owned(), 1, 23)
                            .width(Fill),
                    )
                    .on_press(M::Traffic(Event::Notes(true)))
                    .into()
                } else {
                    crate::widgets::field("", value, move |s| {
                        M::Traffic(Event::Annotate(index, super::AnnotationField::Notes, s))
                    })
                    .padding([2, 4])
                    .size(13)
                    .on_submit(M::Traffic(Event::Notes(true)))
                    .into()
                };
                row = row.push(container(content).height(23).width(col_w).clip(true));
            } else if tab == Tab::Proxy && matches!(field, HasParams | Edited | Tls) {
                row = row.push(
                    cell(field.display(index, entry), 1, 20)
                        .width(col_w)
                        .align_x(iced::Center),
                );
            } else {
                let mut line = match field {
                    Custom(i) => self.custom[i].value(entry).display(),
                    _ => field.display(index, entry),
                };
                if let Some(end) = line.find(['\n', '\r']) {
                    line.truncate(end);
                }
                row = row.push(
                    cell(line, 1, if tab == Tab::Organizer { 23 } else { 20 }).width(col_w),
                );
            }
            row = row.push(space().width(super::split::COL_GAP));
        }
        row.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_keeps_a_column_and_resets_hidden_sort() {
        let mut order = Order::default();
        order.select(Notes);
        order.show(Tab::Organizer, Notes, false);
        assert_eq!(order.field, Number);
        for &(_, field, _) in ORGANIZER {
            order.show(Tab::Organizer, field, false);
        }
        assert_eq!(order.visible(Tab::Organizer).count(), 1);
        for &(_, field, _) in ORGANIZER {
            order.show(Tab::Organizer, field, true);
        }
        assert_eq!(order.visible(Tab::Organizer).count(), ORGANIZER.len());
    }

    #[test]
    fn time_order_accounts_for_timezone_offsets() {
        let mut entries = crate::traffic::tests::sample().project.entries;
        entries[0].time = "2026-02-17T03:30:00+07:00".into();
        entries[1].time = "2026-02-16T23:00:00Z".into();
        let mut order = Order::default();
        let mut rows = [1, 0];
        order.select(Time);
        order.sort(&mut rows, &entries);
        assert_eq!(rows, [0, 1]);
        order.select(Time);
        order.sort(&mut rows, &entries);
        assert_eq!(rows, [1, 0]);
    }

    #[test]
    fn proxy_history_uses_rust_column_order_and_omits_cookie_values() {
        let mut entry = crate::traffic::tests::sample().project.entries.remove(0);
        entry.response="HTTP/1.1 200 OK\r\nSet-Cookie: theme=light; Path=/\r\nset-cookie: lang=id\r\n\r\nSet-Cookie: body=ignore".into();
        entry.url.set_path("/index.html");
        entry.server_ip = Some("192.0.2.12".parse().unwrap());
        entry.listener_port = Some(8080);
        entry.edited = Some(true);
        assert_eq!(
            columns(Tab::Proxy).iter().map(|c| c.1).collect::<Vec<_>>(),
            [
                Number,
                Origin,
                Method,
                Url,
                HasParams,
                Edited,
                Status,
                Size,
                Mime,
                Extension,
                Title,
                Notes,
                Tls,
                Ip,
                Cookies,
                Time,
                ListenerPort,
                Duration
            ]
        );
        assert_eq!(Ip.display(0, &entry), "192.0.2.12");
        assert_eq!(ListenerPort.display(0, &entry), "8080");
        for (ms, expected) in [(-1., ""), (0., ""), (0.02, "<0.1 ms"), (12.5, "12.5 ms")] {
            entry.duration_ms = Some(ms);
            assert_eq!(Duration.display(0, &entry), expected);
        }
        assert_eq!(Edited.display(0, &entry), "✓");
        assert_eq!(Tls.display(0, &entry), "✓");
        assert_eq!(Extension.display(0, &entry), "html");
        assert_eq!(Cookies.display(0, &entry), "theme; lang");
        entry.url.set_query(None);
        entry.request = "GET /index.html HTTP/1.1\r\nCookie: theme=dark\r\n\r\n".into();
        assert_eq!(HasParams.display(0, &entry), "✓");
    }

    #[test]
    fn target_columns_show_title_query_and_review_notes() {
        let mut entry = crate::traffic::tests::sample().project.entries.remove(0);
        entry.response =
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<TITLE> A &amp;\n B </TITLE>".into();
        entry.annotation.get_or_insert_default().notes = "Review".into();
        assert_eq!(SITES.len(), 10);
        assert_eq!(Title.display(0, &entry), "A & B");
        assert_eq!(Mime.display(0, &entry), "HTML");
        assert_eq!(Url.display(0, &entry), "/a/b?q=1");
        assert_eq!(Notes.display(0, &entry), "Review");
    }

    #[test]
    fn column_resize_clamps_persists_updates_total_and_clears_on_restore() {
        let mut order = Order::default();
        let base_total = order.total_width(Tab::Target, 1000.);
        order.set_width(Origin, Some(10.));
        assert_eq!(order.widths, [(Origin, MIN_COL_WIDTH)]);
        order.set_width(Origin, Some(500.));
        assert!(order.total_width(Tab::Target, 1000.) > base_total);
        order.set_width(Origin, None);
        assert!(order.widths.is_empty());
        assert_eq!(order.total_width(Tab::Target, 1000.), base_total);
        order.set_width(Url, Some(420.));
        order.restore();
        assert!(order.widths.is_empty());
    }
}
