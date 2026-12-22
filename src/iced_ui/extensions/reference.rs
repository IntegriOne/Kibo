//! Searchable notes about the current UI. No invented SDK or guest types.
use super::*;
use crate::message_view::{self, Matches, SearchBar};
use iced::widget::column;

const TOPICS: [(&str, &str); 3] = [
    (
        "Extension folder",
        "Installed → Add → Select folder… → Add folder\n\nSelect one local folder per extension.\nIts name and path appear in Details.\nKibo keeps the list in memory for this session.\nRemove leaves the folder on disk.",
    ),
    (
        "Extension status",
        "Installed → Details\n\nThe list shows the selected folders.\nNo code is loaded or run.\nStartup, automatic updates and resource measurements\nare unavailable.",
    ),
    (
        "Output and errors",
        "Installed → Output or Errors\n\nThese panels are empty. Kibo does not start an\nextension or create a log file.",
    ),
];

#[derive(Clone, Debug)]
pub(crate) enum Action {
    Toggle,
    Select(usize),
    Filter(String),
    Find(String),
    Next(bool),
    Case(bool),
}

#[cfg(test)]
#[test]
fn topic_matches_follow_the_selection_and_search_options() {
    let mut reference = Reference::default();
    reference.update(Action::Toggle);
    reference.update(Action::Filter("ERRORS".into()));
    assert!(!reference.collapsed);
    assert_eq!(reference.selected, 2);
    reference.update(Action::Find("kibo".into()));
    assert_eq!(reference.hits.ranges.len(), 1);
    reference.update(Action::Next(false));
    assert_eq!(reference.hits.active, Some(0));
    reference.update(Action::Case(true));
    assert!(reference.hits.ranges.is_empty());
    reference.update(Action::Select(0));
    reference.update(Action::Find("folder".into()));
    assert!(reference.hits.ranges.len() > 1);
}

fn event(action: Action) -> M {
    send(Event::Reference(action))
}

#[derive(Default)]
pub(super) struct Reference {
    collapsed: bool,
    selected: usize,
    filter: String,
    query: String,
    case: bool,
    hits: Matches,
}

impl Reference {
    fn topic(&self) -> &'static str {
        TOPICS[self.selected].1
    }

    pub(super) fn update(&mut self, action: Action) {
        match action {
            Action::Toggle => self.collapsed = !self.collapsed,
            Action::Select(i) if i < TOPICS.len() => self.selected = i,
            Action::Filter(q) => {
                self.filter = q;
                let needle = self.filter.trim().to_lowercase();
                if !needle.is_empty()
                    && let Some(i) = TOPICS
                        .iter()
                        .position(|(name, _)| name.to_lowercase().contains(&needle))
                {
                    self.selected = i;
                    self.collapsed = false;
                }
            }
            Action::Find(search) => self.query = search,
            Action::Case(case) => self.case = case,
            Action::Next(forward) => {
                self.hits.step(forward);
                return;
            }
            _ => return,
        }
        self.hits = Matches::search(self.topic(), &self.query, self.case, false);
    }

    pub(super) fn options(&self) -> View<'_> {
        column![
            title("Search reference text"),
            hline(),
            label("Use the arrows to move between matches in the selected topic."),
            checkbox(self.case)
                .label("Match case")
                .text_size(13.5)
                .size(16)
                .style(|theme: &iced::Theme, status| checkbox::Style {
                    text_color: Some(theme.palette().text),
                    ..checkbox::primary(theme, status)
                })
                .on_toggle(|on| event(Action::Case(on))),
            row![space().width(Fill), primary("OK", M::Dismiss)]
        ]
        .spacing(12)
        .width(365)
        .into()
    }

    fn tree(&self) -> View<'_> {
        let toggle = row![
            label(if self.collapsed { "›" } else { "⌄" }),
            glyph("\u{e8b7}", "□", 14.),
            label("Extensions")
        ]
        .align_y(Center)
        .spacing(7);
        let mut list = column![control(toggle, event(Action::Toggle), CLEAR).padding(4)];
        if !self.collapsed {
            for (i, (name, _)) in TOPICS.iter().enumerate() {
                let icon = glyph("\u{e8a5}", "·", 13.);
                let row = row![icon, label(*name)].align_y(Center).spacing(6);
                let bg = if self.selected == i { SELECTED } else { CLEAR };
                list = list.push(
                    control(row, event(Action::Select(i)), bg)
                        .padding([3, 24])
                        .width(Fill),
                );
            }
        }
        let copy = tooltip(
            control(
                glyph("\u{e8c8}", "⧉", 15.),
                M::Copy(self.topic().into()),
                CLEAR,
            )
            .padding(4),
            paper(label("Copy displayed topic"), HEAD).padding(6),
            tooltip::Position::Bottom,
        );
        column![
            row![
                copy,
                field("Search topics", &self.filter, |s| event(Action::Filter(s)))
            ]
            .spacing(6),
            framed(container(list).padding(5)),
        ]
        .spacing(6)
        .into()
    }

    fn document(&self, width: f32) -> View<'_> {
        let text = self.topic();
        let mut parts: Vec<text::Span<'_, M>> = Vec::new();
        let mut end = 0;
        for (i, range) in self.hits.ranges.iter().enumerate() {
            if range.start > end {
                parts.push(span(&text[end..range.start]));
            }
            // A literal match may overlap the previous one.
            let bg = if self.hits.active == Some(i) {
                message_view::ACTIVE
            } else {
                message_view::MATCH
            };
            parts.push(
                span(&text[end.max(range.start)..range.end])
                    .color(INK)
                    .background(bg),
            );
            end = range.end;
        }
        parts.push(span(&text[end..]));
        let numbers = (1..=text.lines().count())
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let gutter = paper(mono(numbers).tone(MUTED), HEAD)
            .padding([6, 8])
            .height(Fill);
        let body = rich_text(parts)
            .font(iced::Font::MONOSPACE)
            .size(13)
            .wrapping(text::Wrapping::None)
            .style(|theme: &iced::Theme| text::Style {
                color: Some(theme.palette().text),
            });
        let content = framed(row![
            gutter,
            scrollable(container(body).padding(6))
                .direction(scrollable::Direction::Horizontal(Default::default()))
                .width(Fill)
                .height(Fill)
        ]);
        let search = SearchBar {
            query: &self.query,
            hits: &self.hits,
            id: "extension-reference".into(),
            custom: self.case,
            settings: M::Toggle(Popup::Extension(Dialog::SearchOptions)),
        }
        .view(width, true, |action| match action {
            message_view::Action::Find(q) => event(Action::Find(q)),
            message_view::Action::Next(forward) => event(Action::Next(forward)),
            _ => M::Ignore,
        });
        column![content, search].into()
    }

    pub(super) fn view(&self, width: f32) -> View<'_> {
        let left = 312_f32.min(width * 0.36);
        paper(
            column![
                pages::page_title(
                    2,
                    "Extender APIs",
                    "Browse the current interface. A public extension API is not available yet."
                ),
                pages::split(left, self.tree(), self.document(width - left - 40.))
            ]
            .spacing(18),
            BG,
        )
        .padding(12)
        .into()
    }
}
