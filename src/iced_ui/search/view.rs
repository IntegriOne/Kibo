use super::*;
use crate::{Popup, traffic, widgets::*};
use iced::{
    Center, Fill, Length,
    widget::{column, *},
};
use url::Position;

const COLUMNS: [(&str, u16); 5] = [
    ("Source", 70),
    ("Host", 200),
    ("URL", 420),
    ("Status", 60),
    ("Length", 70),
];

fn check(id: window::Id, label: &'static str, on: bool, key: OptionKey) -> View<'static> {
    checkbox(on)
        .label(label)
        .size(16)
        .text_size(13.5)
        .spacing(6)
        .on_toggle(move |v| M::SearchWindow(id, E::Set(key, v)))
        .into()
}

fn centered<'a>(s: impl text::IntoFragment<'a>, width: u16) -> View<'a> {
    container(label(s).size(13.5).wrapping(text::Wrapping::None))
        .center_x(Length::FillPortion(width))
        .clip(true)
        .height(24)
        .padding([0, 4])
        .align_y(Center)
        .into()
}

fn pane_event(id: window::Id, m: M) -> M {
    let event = match m {
        M::Pane(side, action) => E::Pane(side, action),
        M::Traffic(traffic::Event::Layout(layout)) => E::Layout(layout),
        M::Toggle(Popup::Message(side)) => E::Show(side, false),
        M::Toggle(Popup::MessageOptions(side)) => E::Show(side, true),
        _ => return M::Ignore,
    };
    M::SearchWindow(id, event)
}

impl Window {
    fn controls(&self) -> View<'_> {
        use OptionKey::*;
        let id = self.id;
        let o = self.options;
        let run = M::SearchWindow(id, E::Go);
        let query = field("", &self.term, move |s| M::SearchWindow(id, E::Term(s)))
            .width(375)
            .id(self.term_id.clone())
            .on_submit(run.clone());
        let mut options = row![].spacing(12).align_y(Center);
        for (name, value, key) in [
            ("Case sensitive", o.case_sensitive, Case),
            ("Regex", o.regex, Regex),
            ("In-scope only", o.in_scope, Scope),
            ("Negative search", o.negative, Negative),
            ("Dynamic update", o.dynamic, Dynamic),
        ] {
            options = options.push(check(id, name, value, key));
        }
        let left = column![
            bold("Search"),
            row![query, btn("Go", run)].spacing(5).align_y(Center),
            options.wrap()
        ]
        .width(Fill)
        .spacing(5);
        let location = |side: usize, name| check(id, name, o.locations[side], Location(side));
        let right = column![
            bold("Locations"),
            row![
                column![location(0, "Request headers"), location(2, "Request body")]
                    .width(140)
                    .spacing(7),
                column![
                    location(1, "Response headers"),
                    location(3, "Response body")
                ]
                .spacing(7)
            ]
            .spacing(12)
        ]
        .width(300)
        .spacing(10);
        row![left, right]
            .spacing(if self.size.width < 940. { 14 } else { 30 })
            .width(Fill)
            .into()
    }

    fn table<'a>(&'a self, project: &'a Project) -> View<'a> {
        let mut heading = row![].height(25).align_y(Center);
        for (name, width) in COLUMNS {
            heading = heading.push(centered(name, width)).push(vline());
        }
        let mut results = column![].width(Fill);
        for (row, id) in self
            .results
            .iter()
            .copied()
            .skip(self.offset)
            .take(PAGE)
            .enumerate()
        {
            let Some(entry) = project.entries.get(id) else {
                continue;
            };
            let bg = if self.selected == Some(id) {
                SELECTED
            } else if self.zebra && row % 2 == 1 {
                BG
            } else {
                WHITE
            };
            let url = &entry.url[Position::BeforePath..Position::AfterQuery];
            let status = if entry.status == 0 {
                String::new()
            } else {
                entry.status.to_string()
            };
            let length = entry.response_bytes.unwrap_or(entry.response.len());
            let length = if length == 0 {
                String::new()
            } else {
                length.to_string()
            };
            let source = if entry.listener_port.is_some() {
                "Proxy"
            } else {
                "Import"
            };
            let cells = row![
                centered(source, 70),
                space().width(1),
                centered(entry.origin(), 200),
                space().width(1),
                centered(url, 420),
                space().width(1),
                centered(status, 60),
                space().width(1),
                centered(length, 70),
                space().width(1)
            ];
            results = results.push(
                control(cells, M::SearchWindow(self.id, E::Select(id)), bg)
                    .width(Fill)
                    .padding(0),
            );
        }
        let body: View<'a> = if self.results.is_empty() {
            let note = if let Some(message) = &self.error {
                label(message).tone(SEVERITIES[0])
            } else if self.scan.is_some() {
                label("Searching...")
            } else if self.term.is_empty() || self.scanned_scope.is_none() {
                label("Enter a search term and press Go.")
            } else {
                label("No matching messages.")
            };
            container(note).center(Fill).padding(16).into()
        } else {
            scrollable(results)
                .width(Fill)
                .height(Fill)
                .id(self.table_id.clone())
                .into()
        };
        let table = column![paper(heading, HEAD).width(Fill), hline(), body];
        paper(paper(table, WHITE).width(Fill).height(Fill), LINE)
            .padding(1)
            .width(Fill)
            .height(Fill)
            .into()
    }

    fn messages(&self) -> View<'_> {
        let id = self.id;
        let widths = self.widths();
        let pane = |response: bool| {
            let side = usize::from(response);
            self.panes[side]
                .view(
                    response,
                    widths[side],
                    self.layout,
                    false,
                    self.size.height < 690. || self.layout == Layout::Stacked,
                )
                .map(move |m| pane_event(id, m))
        };
        match self.layout {
            Layout::Columns => row![
                container(pane(false)).width(widths[0]).height(Fill),
                split::resize_handle(widths[0], false, false, move |v| M::SearchWindow(
                    id,
                    E::Resize(false, v)
                )),
                pane(true)
            ]
            .height(Fill)
            .width(Fill)
            .into(),
            Layout::Stacked => column![pane(false), hline(), pane(true)]
                .height(Fill)
                .into(),
            Layout::Single(response) => pane(response),
        }
    }

    fn footer(&self) -> View<'_> {
        let n = self.results.len();
        let status = if let Some(message) = &self.error {
            label(message).tone(SEVERITIES[0])
        } else {
            use std::fmt::Write as _;
            let mut text = format!("{n} {}", if n == 1 { "result" } else { "results" });
            if let Some(job) = &self.scan {
                let _ = write!(
                    text,
                    "   ·   Searching {} of {}",
                    job.position, self.searched
                );
            }
            label(text)
        };
        let mut footer = row![
            container(status.wrapping(text::Wrapping::None))
                .width(Fill)
                .clip(true)
        ]
        .spacing(8)
        .align_y(Center);
        if n > PAGE {
            if self.offset > 0 {
                footer = footer.push(link(
                    "‹ Previous",
                    M::SearchWindow(self.id, E::Page(self.offset.saturating_sub(PAGE))),
                ));
            }
            footer = footer.push(label(format!(
                "{}–{}",
                self.offset + 1,
                (self.offset + PAGE).min(n)
            )));
            if self.offset + PAGE < n {
                footer = footer.push(link(
                    "Next ›",
                    M::SearchWindow(self.id, E::Page(self.offset + PAGE)),
                ));
            }
        }
        footer.height(24).into()
    }

    fn dialog(&self, response: bool, options: bool) -> View<'_> {
        let id = self.id;
        let pane = &self.panes[usize::from(response)];
        let caption = if options {
            "Message editor"
        } else if response {
            "Response"
        } else {
            "Request"
        };
        let mut menu = column![
            row![
                title(caption),
                space().width(Fill),
                link("×", M::SearchWindow(id, E::Dismiss))
            ]
            .align_y(Center),
            hline()
        ]
        .spacing(9)
        .width(335);
        if options {
            menu = menu.push(pane.settings(response).map(move |m| pane_event(id, m)));
        } else if self.selected.is_some() {
            menu = menu.push(btn("Copy", M::SearchWindow(id, E::Copy(response, false))));
            if pane.selection().is_some() {
                menu = menu.push(btn(
                    "Copy search match",
                    M::SearchWindow(id, E::Copy(response, true)),
                ));
            }
            menu = menu.push(btn(
                "Message settings",
                M::SearchWindow(id, E::Show(response, true)),
            ));
        } else {
            menu = menu.push(label("Select a search result to view its message."));
        }
        paper(paper(menu, WHITE).padding(14), LINE)
            .padding(1)
            .into()
    }

    pub fn view<'a>(&'a self, project: &'a Project) -> View<'a> {
        let id = self.id;
        let available = self.size.height - if self.size.width < 940. { 165. } else { 140. };
        let min_viewer = if self.layout == Layout::Stacked {
            245.
        } else {
            155.
        };
        let height = self
            .table_height
            .unwrap_or(available * 0.45)
            .clamp(75., (available - min_viewer).max(75.));
        let table = container(self.table(project)).height(height).width(Fill);
        let split = split::resize_handle(height, true, false, move |v| {
            M::SearchWindow(id, E::Resize(true, v))
        });
        let content = column![
            self.controls(),
            space().height(8),
            table,
            split,
            self.messages(),
            space().height(4),
            self.footer()
        ]
        .padding(10)
        .width(Fill)
        .height(Fill);
        let mut root = stack![paper(content, WHITE).width(Fill).height(Fill)];
        if let Some((side, settings)) = self.popup {
            root = root
                .push(opaque(
                    mouse_area(space().width(Fill).height(Fill))
                        .on_press(M::SearchWindow(id, E::Dismiss)),
                ))
                .push(container(opaque(self.dialog(side, settings))).center(Fill));
        }
        root.into()
    }
}
