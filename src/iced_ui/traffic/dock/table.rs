use super::*;
use iced::Length;
use iced::widget::column;
use kibo::core::log_entry::local_instant as time;
use std::borrow::Cow;

pub(super) const COLUMNS: [(&str, u16); 7] = [
    ("Time", 136),
    ("Source", 63),
    ("Issue type", 168),
    ("Host", 128),
    ("Path", 65),
    ("Severity", 86),
    ("Confidence", 100),
];
pub(super) const LEVELS: [&str; 5] = [
    "Critical / High",
    "Medium",
    "Low",
    "Information / Other",
    "False positive",
];
const PAGE: usize = 200;

#[derive(Default)]
pub(super) struct Layout {
    pub search: String,
    pub hidden: [bool; 7],
    pub excluded: [bool; 5],
    sort: Option<(usize, bool)>,
    more: usize,
}

fn level(issue: &Issue) -> usize {
    if issue.false_positive() {
        4
    } else {
        severity(&issue.severity)
    }
}
fn value(issue: &Issue, col: usize) -> Cow<'_, str> {
    match col {
        0 => return Cow::Owned(kibo::core::log_entry::display_time(&issue.time)),
        1 => &issue.source,
        2 => &issue.title,
        3 => &issue.host,
        4 => &issue.path,
        5 => &issue.severity,
        _ => &issue.confidence,
    }
    .into()
}

impl Layout {
    pub fn update(&mut self, event: E) {
        match event {
            E::Search(q) => self.search = q,
            E::Severity(i, on) => self.excluded[i] = !on,
            E::FilterAll => self.excluded.fill(false),
            E::Sort(i) => {
                self.sort = match self.sort {
                    Some((old, true)) if old == i => None,
                    Some((old, false)) if old == i => Some((i, true)),
                    _ => Some((i, false)),
                }
            }
            E::Show(i, on) => {
                if on || self.hidden.iter().filter(|h| !**h).count() > 1 {
                    self.hidden[i] = !on;
                    if !on && self.sort.is_some_and(|(idx, _)| idx == i) {
                        self.sort = None;
                    }
                }
            }
            E::Defaults => {
                self.hidden.fill(false);
                self.sort = None;
            }
            E::More => {
                self.more += PAGE;
                return;
            }
            _ => return,
        }
        self.more = 0;
    }
    pub fn rows<'a>(&self, issues: impl Iterator<Item = &'a Issue>) -> Vec<(usize, &'a Issue)> {
        let q = self.search.trim().to_lowercase();
        let mut rows: Vec<_> = issues
            .enumerate()
            .filter(|(_, issue)| {
                (!self.excluded.iter().any(|v| *v) || !self.excluded[level(issue)])
                    && (q.is_empty()
                        || (0..COLUMNS.len()).any(|i| value(issue, i).to_lowercase().contains(&q)))
            })
            .collect();
        if let Some((col, desc)) = self.sort {
            match col {
                0 => rows.sort_by_cached_key(|(_, i)| time(&i.time)),
                5 => rows.sort_by_key(|(_, i)| level(i)),
                _ => rows.sort_by_cached_key(|(_, i)| value(i, col).to_lowercase()),
            }
            if desc {
                rows.reverse();
            }
        }
        rows
    }
    fn visible(&self) -> impl Iterator<Item = (usize, (&'static str, u16))> + '_ {
        COLUMNS
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !self.hidden[*i])
    }
    fn header(&self) -> View<'static> {
        let mut line = row![].height(25);
        for (i, (name, w)) in self.visible() {
            let arrow = match self.sort {
                Some((c, desc)) if c == i => {
                    if desc {
                        " ▼"
                    } else {
                        " ▲"
                    }
                }
                _ => "",
            };
            line = line
                .push(
                    control(
                        cell(format!("{name}{arrow}"), 1, 25),
                        send(E::Sort(i)),
                        HEAD,
                    )
                    .width(Length::FillPortion(w))
                    .padding(0),
                )
                .push(vline());
        }
        line.into()
    }
    fn line<'a>(&self, issue: &'a Issue) -> View<'a> {
        let mut line = row![].height(23).align_y(Center);
        let rank = level(issue).min(3);
        for (i, (_, w)) in self.visible() {
            let value = value(issue, i);
            let value = if value.is_empty() {
                Cow::Borrowed("—")
            } else {
                value
            };
            let mut text = label(value).size(13).wrapping(text::Wrapping::None);
            if i == 5 && rank < 3 {
                text = text.tone(SEVERITIES[rank]);
            }
            let mut content = row![].spacing(5).align_y(Center);
            if i == 2 {
                content = content.push(issues::issue_badge(issue));
            }
            line = line
                .push(
                    container(content.push(text))
                        .width(Length::FillPortion(w))
                        .clip(true)
                        .padding([0, 5]),
                )
                .push(space().width(1));
        }
        line.into()
    }
}

impl App {
    pub(super) fn dock_issues(&self, width: f32) -> View<'_> {
        let state = &self.dock;
        let layout = &state.layout;
        let rows = layout.rows(self.issues());
        let count = rows.len();
        let filter = if layout.excluded.iter().any(|v| *v) {
            format!("Filter: {count} matching issues")
        } else {
            "Filter: Showing all issues".to_owned()
        };
        let mut tools = row![
            btn(filter, M::Toggle(Popup::Dock(Dialog::Filter))),
            space().width(Fill),
        ]
        .spacing(9)
        .align_y(Center);
        if !state.selection.is_empty() {
            tools = tools.push(link(
                format!("{} selected", state.selection.len()),
                actions(Selection::Chosen),
            ));
        }
        tools = tools
            .push(field("Search issues", &layout.search, |s| send(E::Search(s))).width(190))
            .push(tooltip(
                control(
                    glyph("\u{e712}", "⋮", 16.),
                    M::Toggle(Popup::Dock(Dialog::Columns)),
                    CLEAR,
                ),
                paper(label("Table layout"), HEAD).padding(6),
                tooltip::Position::Left,
            ));
        let mut list = column![].width(Fill);
        let limit = PAGE + layout.more;
        for (r, &(id, issue)) in rows.iter().take(limit).enumerate() {
            let bg = if state.selection.contains(&id) {
                SELECTED
            } else if self.settings.store.current.zebra && r % 2 == 1 {
                BG
            } else {
                WHITE
            };
            let button = control(layout.line(issue), send(E::Select(id)), bg)
                .width(Fill)
                .padding(0);
            list = list.push(mouse_area(button).on_right_press(send(E::Context(id))));
        }
        if count == 0 {
            list = list.push(container(label("No matching issues")).padding(10));
        }
        if count > limit {
            list = list.push(link(
                format!("Show more  ·  {limit} of {count}"),
                send(E::More),
            ));
        }
        let left = self
            .traffic
            .sizes
            .advisory
            .unwrap_or(width * 0.6)
            .clamp(320., (width - 245.).max(320.));
        let min = layout
            .visible()
            .map(|(_, (_, w))| f32::from(w))
            .sum::<f32>();
        let table = column![
            layout.header(),
            hline(),
            scrollable(list).id("dock-rows").width(Fill).height(Fill)
        ]
        .width(left.max(min))
        .height(Fill);
        let table = scrollable(table)
            .direction(scrollable::Direction::Horizontal(Default::default()))
            .width(left)
            .height(Fill);
        let mut info = column![].spacing(8).width(Fill);
        if let Some(issue) = state
            .focus
            .and_then(|focus| rows.iter().find_map(|&(id, x)| (focus == id).then_some(x)))
        {
            info = info
                .push(
                    row![issues::issue_badge(issue), title(&issue.title).size(17)]
                        .spacing(8)
                        .align_y(Center),
                )
                .push(issues::advisory_fields(issue))
                .push(hline())
                .push(issues::advisory_text(issue));
            for (kind, raw) in [
                ("Request mark", issue.attachment(false)),
                ("Response mark", issue.attachment(true)),
            ] {
                if let Some(bytes) = raw {
                    let text = kibo::core::bytes::latin1(&bytes[..bytes.len().min(64 * 1024)]);
                    let spans = issues::evidence_ranges(issue, &text, kind == "Response mark");
                    if let Some(first) = spans.first() {
                        info = info.push(
                            label(format!(
                                "{kind} · {} match{} ({}..{})",
                                spans.len(),
                                if spans.len() == 1 { "" } else { "es" },
                                first.start,
                                first.end
                            ))
                            .size(12)
                            .tone(ACCENT),
                        );
                    }
                }
            }
        }
        let advisory = scrollable(info.padding(10))
            .id("dock-advisory")
            .height(Fill)
            .width(Fill);
        column![
            container(tools).padding([4, 10]),
            hline(),
            row![
                table,
                super::super::divider(Part::Advisory, left, false),
                advisory
            ]
            .height(Fill)
        ]
        .height(Fill)
        .into()
    }
}
