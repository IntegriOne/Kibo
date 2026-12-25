//! Logger owns a view of the local archive. Pausing it never drops a
//! project entry, affects the other tools, or starts a network listener.
use super::{App, Event as E, FileAction, M, MIME, Popup, STATUS, Tab, View};
use crate::{settings, widgets::*};
use iced::{
    Center, Fill,
    widget::{column, *},
};
use std::ops::Range;

#[derive(Default)]
pub(super) struct Log {
    pub paused: bool,
    pub reveal: Option<usize>,
    skipped: Vec<Range<usize>>,
}

impl Log {
    fn skip(&mut self, added: Range<usize>) {
        if added.is_empty() {
            return;
        }
        if let Some(last) = self.skipped.last_mut()
            && last.end == added.start
        {
            last.end = added.end;
        } else {
            self.skipped.push(added);
        }
    }
    pub fn omitted(&self) -> usize {
        self.skipped.iter().map(Range::len).sum()
    }
    pub fn includes(&self, index: usize) -> bool {
        let n = self.skipped.partition_point(|span| span.end <= index);
        self.skipped.get(n).is_none_or(|r| !r.contains(&index))
    }
    pub fn reload(&mut self) {
        self.skipped.clear();
    }
}

pub(super) fn filter_button<'a>(summary: String, action: M) -> View<'a> {
    let caption = container(label(summary).wrapping(text::Wrapping::None))
        .width(Fill)
        .clip(true);
    let line = row![glyph("\u{e71c}", "▽", 14.), caption]
        .spacing(6)
        .align_y(Center);
    button(line)
        .on_press(action)
        .padding([4, 8])
        .width(Fill)
        .style(|theme: &iced::Theme, status| {
            let hot = matches!(status, button::Status::Hovered | button::Status::Pressed);
            let bg = if hot {
                surface(theme, SELECTED)
            } else {
                surface(theme, HEAD)
            };
            button::Style {
                background: Some(bg.into()),
                text_color: theme.palette().text,
                border: iced::Border {
                    color: surface(theme, LINE),
                    width: 1.0,
                    radius: 3.0.into(),
                },
                ..Default::default()
            }
        })
        .into()
}
pub(super) fn more() -> View<'static> {
    tooltip(
        control(glyph("\u{e712}", "⋮", 15.), M::Toggle(Popup::Export), CLEAR).padding(3),
        paper(label("Table layout and export"), HEAD).padding(5),
        tooltip::Position::Left,
    )
    .into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoryVisibilityCounts {
    pub recorded: usize,
    pub ws_frames_recorded: usize,
    pub visible: usize,
    pub hidden_by_filter: usize,
    pub not_recorded: usize,
    pub not_recorded_off: usize,
    pub not_recorded_out_of_scope: usize,
    pub not_recorded_capacity: usize,
    pub not_recorded_buffer: usize,
    pub not_recorded_http_limit: usize,
    pub not_recorded_ws_limit: usize,
}

impl App {
    // A direct "Open in Logger" may have to wait for the sorted index.
    // Ordinary appends should leave the user's scroll position alone.
    pub(super) fn reveal_logger_row(&mut self) -> iced::Task<M> {
        let Some(id) = self.traffic.log.reveal else {
            return iced::Task::none();
        };
        if self.tab != Tab::Logger || !self.history_complete() {
            return iced::Task::none();
        }
        self.traffic.log.reveal = None;
        if self.traffic.selected != Some(id) {
            return iced::Task::none();
        }
        let rows = self.filtered();
        let Some(position) = rows.iter().position(|&i| i == id) else {
            return iced::Task::none();
        };
        let y = position as f32 * super::HISTORY_ROW_HEIGHT;
        self.traffic.table_scroll = y;
        operation::scroll_to(
            super::LOGGER_HISTORY,
            operation::AbsoluteOffset { x: 0., y },
        )
    }

    pub(crate) fn history_visibility_counts(&self, visible: usize) -> HistoryVisibilityCounts {
        let recorded = self.project.entries.len();
        let hidden_by_filter = self.proxy_table_total().saturating_sub(visible);
        let (policy, history_skips) = self.settings.proxy_skip_counts();
        let cap = history_skips.total();
        let not_recorded = policy.total() + cap;
        let ws_frames_recorded = if not_recorded > 0 {
            self.project.entries.iter().map(|e| e.frames.len()).sum()
        } else {
            0
        };
        HistoryVisibilityCounts {
            recorded,
            ws_frames_recorded,
            visible,
            hidden_by_filter,
            not_recorded,
            not_recorded_off: policy.off,
            not_recorded_out_of_scope: policy.out_of_scope,
            not_recorded_capacity: cap,
            not_recorded_buffer: history_skips.buffer,
            not_recorded_http_limit: history_skips.http_limit,
            not_recorded_ws_limit: history_skips.frame_limit,
        }
    }

    pub(crate) fn archive_added(&mut self, range: Range<usize>) {
        if self.traffic.log.paused {
            self.traffic.log.skip(range);
        } else if !range.is_empty() {
            self.traffic.selected = range.last();
        }
    }

    /// Records a new transaction or merges an ID-matched update into the existing row
    /// while refreshing any cached Logger/Proxy projection in place.
    pub(crate) fn upsert_history_entry(&mut self, entry: kibo::Entry) -> kibo::EntryUpsert {
        let outcome = self.project.upsert_entry(entry);
        match outcome {
            kibo::EntryUpsert::Added(idx) => {
                let selected = self.traffic.selected;
                self.archive_added(idx..idx + 1);
                if selected.is_some() && !self.traffic.log.paused {
                    self.traffic.selected = selected;
                }
            }
            kibo::EntryUpsert::Updated(idx) => {
                self.traffic.index.update_row(idx, &self.project);
            }
        }
        outcome
    }

    /// Resolves export indices from the active Logger/Proxy selection or current filter projection.
    pub(crate) fn export_rows(&self, selected: bool) -> Vec<usize> {
        if selected {
            self.selected_requests()
        } else {
            self.filtered()
        }
    }
    pub(super) fn capture_row(&self) -> View<'_> {
        let log = &self.traffic.log;
        let total = self.project.entries.len();
        let skipped = log.omitted();
        let summary = if skipped == 0 {
            format!("Capture filter: Imports and local listeners  |  {total} exchanges")
        } else {
            format!(
                "Capture filter: Imports and local listeners  |  {} shown in log  |  {skipped} skipped",
                total - skipped
            )
        };
        let toggle = toggler(!log.paused)
            .label(if log.paused {
                "Logging off"
            } else {
                "Logging on"
            })
            .on_toggle(|on| M::Traffic(E::Logging(on)))
            .text_size(13)
            .size(15)
            .spacing(9)
            .style(themed_toggler_style);
        let help = control(glyph("\u{e897}", "?", 18.), M::Toggle(Popup::Logger), CLEAR).padding(2);
        let row = row![
            filter_button(summary, M::Toggle(Popup::Logger)),
            toggle,
            help
        ]
        .spacing(12)
        .align_y(Center);
        paper(row, BG)
            .padding(iced::Padding::new(10.).bottom(0).right(5))
            .width(Fill)
            .into()
    }
    pub(crate) fn logger_dialog(&self) -> View<'_> {
        let log = &self.traffic.log;
        let skipped = log.omitted();
        let mut info=column![bold("Capture filter"),
            label("Logging controls whether new imports and local listener summaries appear in Logger. Proxy history logging is configured in Proxy settings."),
            label(format!("{} exchanges in the project. {} skipped while logging was off.",self.project.entries.len(),skipped)),
            toggler(!log.paused).label(if log.paused{"Logging off"}else{"Logging on"}).size(16).text_size(14)
                .style(themed_toggler_style)
                .on_toggle(|v|M::Traffic(E::Logging(v)))
        ].spacing(12);
        if skipped != 0 {
            info = info.push(btn("Include skipped exchanges", M::Traffic(E::ReloadLog)));
        }
        info.push(hline()).push(bold("View filter")).push(label("Search and filters narrow the visible list and matching exports. Reopening a saved project restores all exchanges."))
            .push(row![primary("Import traffic",M::File(FileAction::Traffic)),btn("View filter",M::Toggle(Popup::Filter)),
                 btn("Performance",settings::Page::Performance.open())].spacing(6)).into()
    }

    pub(super) fn filter_row(&self, visible: usize) -> View<'_> {
        let t = &self.traffic;
        let f = t.filter_for(self.tab);
        let organizer = self.tab == Tab::Organizer;
        let proxy = self.tab == Tab::Proxy;
        let counts = proxy.then(|| self.history_visibility_counts(visible));
        let mut parts = Vec::new();
        if !self.search.trim().is_empty() {
            if organizer {
                parts.push(format!("Showing items matching \"{}\"", self.search.trim()));
            } else {
                let total = if let Some(c) = counts {
                    c.visible + c.hidden_by_filter
                } else if self.tab == Tab::Logger {
                    self.project.entries.len() - t.log.omitted()
                } else {
                    self.project.entries.len()
                };
                parts.push(format!("Showing {visible} of {total} items"));
            }
        }
        if t.scope_for(self.tab) {
            parts.push("In scope only".into());
        }
        if f.status != STATUS[0].1
            && let Some((label, _)) = STATUS.iter().find(|(_, value)| *value == f.status)
        {
            parts.push(format!("Status {label}"));
        }
        if f.mime != MIME[0].1
            && let Some((label, _)) = MIME.iter().find(|(_, value)| *value == f.mime)
        {
            parts.push(format!("{label} only"));
        }
        if !f.hidden_status.is_empty() {
            parts.push(format!(
                "Hiding {}",
                STATUS
                    .iter()
                    .filter(|(_, v)| f.hidden_status.contains(v))
                    .map(|(s, _)| *s)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !f.hidden_mime.is_empty() {
            let hidden = MIME
                .iter()
                .filter_map(|(name, v)| f.hidden_mime.contains(v).then_some(*name))
                .collect::<Vec<_>>();
            if hidden.len() == MIME.len() - 1 {
                parts.push("Hiding all content types".into())
            } else {
                parts.push(format!("Hiding {}", hidden.join(", ")));
            }
        }
        if f.parameterised_only {
            parts.push("Parameterised only".into());
        }
        if let Some(search) = &f.content {
            let (term, _, _, negative) = search.options();
            parts.push(format!(
                "{} {}",
                if negative { "Excluding" } else { "Containing" },
                term
            ));
        }
        if f.hide_not_found {
            parts.push("Hiding 404".into());
        }
        if f.highlighted_only {
            parts.push("Highlighted only".into());
        }
        if f.notes_only {
            parts.push("Notes only".into());
        }
        if !f.include_extensions.is_empty() || !f.exclude_extensions.is_empty() {
            parts.push("File extensions filtered".into());
        }
        if organizer {
            t.organizer.groups.summarize(&mut parts);
        }
        if let Some(c) = counts
            && c.hidden_by_filter > 0
            && self.search.trim().is_empty()
        {
            parts.insert(
                0,
                format!(
                    "{visible} of {} shown ({} hidden by filter)",
                    c.visible + c.hidden_by_filter,
                    c.hidden_by_filter
                ),
            );
        }
        let summary = if proxy && t.proxy_history.script_mode && !t.proxy_history.off {
            if t.proxy_history.script.error().is_some() {
                "Script inactive · check the filter".into()
            } else {
                format!("Script mode · {visible} items")
            }
        } else if parts.is_empty() || (proxy && t.proxy_history.off) {
            "Showing all items".into()
        } else {
            parts.join(" · ")
        };
        let name = if organizer || proxy {
            "Filter settings"
        } else {
            "View filter"
        };
        let search = field(
            if proxy { "Search URL" } else { "Search" },
            &self.search,
            M::Search,
        )
        .width(if organizer {
            210.
        } else {
            (self.width / self.zoom * 0.23).clamp(138., 280.)
        });
        let mut content = row![
            filter_button(format!("{name}: {summary}"), M::Toggle(Popup::Filter)),
            search
        ]
        .align_y(Center)
        .spacing(10);
        if proxy {
            content = content.push(
                toggler(!t.proxy_history.off)
                    .label("Filter on")
                    .text_size(13)
                    .size(16)
                    .style(themed_toggler_style)
                    .on_toggle(|v| M::Traffic(E::ProxyFilter(v))),
            );
            if let Some(c) = counts
                && c.not_recorded > 0
            {
                let detail = format!(
                    "Recorded: {} HTTP rows, {} WS frames ({} hidden by filter)\nNot recorded before history:\nLogging off: {}\nOut of scope: {}\nBuffer full: {}\nHTTP limit: {}\nWS frame limit: {}",
                    c.recorded,
                    c.ws_frames_recorded,
                    c.hidden_by_filter,
                    c.not_recorded_off,
                    c.not_recorded_out_of_scope,
                    c.not_recorded_buffer,
                    c.not_recorded_http_limit,
                    c.not_recorded_ws_limit
                );
                let summary = format!(
                    "{} not recorded ({} off, {} scope, {} cap)",
                    c.not_recorded,
                    c.not_recorded_off,
                    c.not_recorded_out_of_scope,
                    c.not_recorded_capacity
                );
                content = content.push(tooltip(
                    label(summary).size(12),
                    paper(label(detail), HEAD).padding(6),
                    tooltip::Position::Bottom,
                ));
            }
        }
        if proxy && t.intercept.removed_count() > 0 {
            content = content.push(link(
                format!("Restore {}", t.intercept.removed_count()),
                M::Traffic(E::Intercept(super::intercept::Action::Restore)),
            ));
        }
        if proxy || organizer {
            content = content.push(
                control(
                    glyph("\u{e897}", "?", 17.),
                    M::Toggle(Popup::HistoryHelp),
                    CLEAR,
                )
                .padding(3),
            );
        }
        let content = content.push(more());
        let padding = if self.height / self.zoom < 680. {
            iced::Padding::new(5.).left(10)
        } else {
            iced::Padding::new(10.)
                .right(5)
                .bottom(if self.tab == Tab::Logger { 19. } else { 10. })
        };
        paper(content, BG).padding(padding).width(Fill).into()
    }
}
