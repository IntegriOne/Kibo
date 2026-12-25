use super::*;
use Event as E;
use FileAction as F;
use Message as M;
use iced::{
    Center, Fill,
    widget::{column, *},
};
pub(crate) mod archive;
pub(crate) mod attack_panels;
pub(crate) mod attack_results;
pub(crate) mod collaborator;

mod intro;
pub(crate) mod intruder;
pub(crate) mod mcp;
pub(crate) mod sequence;
#[derive(Default)]
pub struct Tools {
    pub(crate) archive: archive::Archive,
    pub(crate) workspace: intruder::Workspace,
    pub(crate) mcp: mcp::Panel,
    pub(crate) collaborator: collaborator::Panel,
    pub sequence: sequence::State,
    interaction: usize,
    interaction_rows: InteractionRows,
    intruder_intro_closed: bool,
    repeater_intro_closed: bool,
}
#[derive(Debug, Clone)]
pub enum Event {
    Interaction(usize),
    InteractionScroll(f32),
    Review(intruder::Event),
    Collab(collaborator::Event),
    CloseIntro { never: bool },
}

const ROW_HEIGHT: u16 = 21;
const VISIBLE_ROWS: usize = 10;
const INTERACTION_LIST: &str = "interaction-list";

// Keep project indices in ascending order. An unfiltered list needs no index.
#[derive(Default)]
struct InteractionRows {
    filtered: Option<Vec<usize>>,
    scroll: f32,
}

impl InteractionRows {
    fn len(&self, total: usize) -> usize {
        self.filtered.as_ref().map_or(total, Vec::len)
    }

    fn index(&self, row: usize, total: usize) -> usize {
        let position = self.len(total) - 1 - row;
        self.filtered
            .as_ref()
            .map_or(position, |rows| rows[position])
    }

    fn visible(&self, total: usize) -> std::ops::Range<usize> {
        let len = self.len(total);
        let top = (self.scroll / f32::from(ROW_HEIGHT)) as usize;
        let top = top.min(len.saturating_sub(VISIBLE_ROWS));
        // Include a screen on either side for wheel scrolling and partial rows.
        top.saturating_sub(VISIBLE_ROWS)..(top + 2 * VISIBLE_ROWS).min(len)
    }

    fn selected(&self, selected: usize, total: usize) -> Option<usize> {
        if selected < total
            && self
                .filtered
                .as_ref()
                .is_none_or(|rows| rows.binary_search(&selected).is_ok())
        {
            Some(selected)
        } else {
            (self.len(total) > 0).then(|| self.index(0, total))
        }
    }
}

impl App {
    pub(super) fn reset_interaction_rows(&mut self, next: Tab) {
        // A reselected tab keeps its native scroll offset. Leaving destroys the list.
        let rows = &mut self.tools.interaction_rows;
        rows.filtered = None;
        if next != Tab::Collaborator || self.tab != next {
            rows.scroll = 0.;
        }
    }

    pub(super) fn filter_interaction_rows(&mut self) -> Task<M> {
        let search = self.search.to_lowercase();
        let archive_len = self.project.interactions.len();
        let chips = self.tools.collaborator.protocols;
        let any_chip = chips.iter().any(|pressed| *pressed);
        // No chip pressed means no filter: every protocol shows (legacy RowFilter).
        let protocol_ok = |protocol: &str| match collaborator::protocol_chip(protocol) {
            Some(chip) => !any_chip || chips[chip],
            None => true,
        };
        // Merged ascending positions: the saved archive first, then the live
        // arrivals; the newest entry renders at the top of the table.
        let mut filtered = Vec::new();
        for (i, entry) in self.project.interactions.iter().enumerate() {
            if protocol_ok(&entry.protocol) && entry.matches(&search) {
                filtered.push(i);
            }
        }
        for (i, entry) in self.tools.collaborator.live().iter().enumerate() {
            if protocol_ok(&entry.protocol) && collaborator::live_matches(entry, &search) {
                filtered.push(archive_len + i);
            }
        }
        self.tools.interaction_rows = InteractionRows {
            filtered: (!search.is_empty() || any_chip).then_some(filtered),
            scroll: 0.,
        };
        operation::snap_to(INTERACTION_LIST, operation::RelativeOffset::START)
    }

    pub(super) fn tool_event(&mut self, event: Event) -> Task<M> {
        let t = &mut self.tools;
        match event {
            E::Interaction(i) => {
                t.interaction = i;
                // Selecting a live arrival marks it looked at (`viewed` set).
                let archive_len = self.project.interactions.len();
                if i >= archive_len {
                    t.collaborator.mark_read(i - archive_len);
                }
            }
            E::InteractionScroll(y) => {
                if self.tab == Tab::Collaborator {
                    t.interaction_rows.scroll = y;
                }
            }
            E::CloseIntro { never } => {
                let prefs = &mut self.settings.store.current;
                let (closed, hidden) = match self.tab {
                    Tab::Intruder => (&mut t.intruder_intro_closed, &mut prefs.hide_intruder_intro),
                    Tab::Repeater => (&mut t.repeater_intro_closed, &mut prefs.hide_repeater_intro),
                    _ => return Task::none(),
                };
                *closed = true;
                if never {
                    *hidden = true;
                    self.settings.persist();
                }
                self.ensure_repeater_start_tab();
            }
            E::Collab(event) => {
                let mut refilter = matches!(event, collaborator::Event::Protocol(_));
                let reset_rows = matches!(event, collaborator::Event::Clear);
                let live_before = self.tools.collaborator.live_len();
                let options = self.settings.store.current.collaborator_options();
                let task = self.tools.collaborator.update(event, options);
                if self.tools.collaborator.live_len() > live_before {
                    self.mark_dirty();
                    if !self.search.trim().is_empty()
                        || self.tools.collaborator.protocols.contains(&true)
                        || self.tools.interaction_rows.filtered.is_some()
                    {
                        refilter = true;
                    }
                }
                if reset_rows {
                    self.tools.interaction_rows = InteractionRows::default();
                }
                return if refilter {
                    Task::batch([task, self.filter_interaction_rows()])
                } else {
                    task
                };
            }
            E::Review(intruder::Event::Start) => {
                t.intruder_intro_closed = true;
                let errors = t.workspace.tab_mut().validate();
                if errors.is_empty() {
                    let tab = t.workspace.active_tab();
                    self.pending_attack = Some(tab);
                } else {
                    t.workspace.errors = Some(errors);
                }
            }
            E::Review(intruder::Event::StartAnyway) => {
                t.workspace.errors = None;
                // With no target host there is nowhere to send it: go back
                // quietly, as the reference does (`IntruderTool:566`).
                if !t.workspace.tab().target.service().host().trim().is_empty() {
                    let tab = t.workspace.active_tab();
                    self.pending_attack = Some(tab);
                }
            }
            E::Review(intruder::Event::Pay(ref edit))
                if attack_panels::async_pay_task(attack_panels::Host::Tab, edit).is_some() =>
            {
                t.intruder_intro_closed = true;
                return attack_panels::async_pay_task(attack_panels::Host::Tab, edit)
                    .unwrap_or_else(Task::none);
            }
            E::Review(intruder::Event::List(target, ref ev))
                if attack_panels::async_list_task(attack_panels::Host::Tab, target, ev)
                    .is_some() =>
            {
                t.intruder_intro_closed = true;
                return attack_panels::async_list_task(attack_panels::Host::Tab, target, ev)
                    .unwrap_or_else(Task::none);
            }
            E::Review(event) => {
                t.intruder_intro_closed = true;
                let persist_intro =
                    matches!(event, intruder::Event::PayloadsIntroClose { never: true });
                let mutates_project = matches!(
                    event,
                    intruder::Event::New
                        | intruder::Event::Duplicate(_)
                        | intruder::Event::Commit
                        | intruder::Event::Close(_)
                        | intruder::Event::CloseOthers(_)
                        | intruder::Event::CloseLeft(_)
                        | intruder::Event::CloseRight(_)
                        | intruder::Event::TargetUrl(_)
                        | intruder::Event::UpdateHost(_)
                        | intruder::Event::AttackType(_)
                        | intruder::Event::RequestEdit(_)
                        | intruder::Event::AddMark
                        | intruder::Event::ClearMarks
                        | intruder::Event::AutoMark
                        | intruder::Event::Pay(_)
                        | intruder::Event::Rules(_)
                        | intruder::Event::Extract(_)
                        | intruder::Event::List(..)
                        | intruder::Event::Pool(_)
                        | intruder::Event::Settings(_)
                        | intruder::Event::IteratorEdit(_)
                );
                let prefs = &mut self.settings.store.current;
                t.workspace.update(event, prefs);
                if persist_intro {
                    self.settings.persist();
                }
                if mutates_project {
                    self.mark_dirty();
                }
            }
        }
        Task::none()
    }
    pub(crate) fn showing_tool_intro(&self) -> bool {
        let prefs = &self.settings.store.current;
        match self.tab {
            Tab::Intruder => {
                !self.tools.intruder_intro_closed
                    && !prefs.hide_intruder_intro
                    && !self.tools.workspace.results
                    && self.project.entries.is_empty()
                    && self.tools.archive.len() == 0
            }
            Tab::Repeater => {
                !self.tools.repeater_intro_closed
                    && !prefs.hide_repeater_intro
                    && self.project.drafts.is_empty()
                    && self.project.draft_counter == 0
            }
            _ => false,
        }
    }

    pub(super) fn tool_view(&self) -> View<'_> {
        if self.showing_tool_intro() {
            return intro::view(self.tab);
        }
        let t = &self.tools;
        let content: View = match self.tab {
            Tab::Repeater => return self.repeater(),
            Tab::Comparer => return self.comparer_view(),
            Tab::Decoder => return self.decoder.view(),
            Tab::Sequencer => self.sequencer(),
            Tab::Collaborator => {
                let archive = &self.project.interactions;
                let archive_len = archive.len();
                let total = archive_len + t.collaborator.live_len();
                let rows = &t.interaction_rows;
                let visible = rows.visible(total);
                let spacer = |count: usize| space().height(count as f32 * f32::from(ROW_HEIGHT));
                let mut list = column![spacer(visible.start)];
                let remaining = rows.len(total) - visible.end;
                for row in visible {
                    let pos = rows.index(row, total);
                    // Ascending positions: archive first, then live arrivals.
                    // The newest entry (last position) renders at the top.
                    let (time, protocol, source, payload, unread) =
                        if let Some(entry) = archive.get(pos) {
                            (
                                kibo::core::log_entry::display_time(&entry.timestamp),
                                entry.protocol.clone(),
                                entry.remote_address.clone(),
                                entry.full_id.clone(),
                                false,
                            )
                        } else {
                            match t.collaborator.live_row(pos - archive_len) {
                                Some(entry) => (
                                    entry.timestamp.clone(),
                                    entry.protocol.to_uppercase(),
                                    entry.remote_address.clone(),
                                    entry.full_id.clone(),
                                    t.collaborator.is_unread(pos - archive_len),
                                ),
                                None => continue,
                            }
                        };
                    list = list.push(
                        control(
                            row![
                                cell_font(pos + 1, 1, ROW_HEIGHT, unread),
                                cell_font(time, 3, ROW_HEIGHT, unread),
                                cell_font(protocol, 2, ROW_HEIGHT, unread),
                                cell_font(payload, 5, ROW_HEIGHT, unread),
                                cell_font(source, 3, ROW_HEIGHT, unread),
                            ],
                            M::Tool(E::Interaction(pos)),
                            if pos == t.interaction {
                                SELECTED
                            } else {
                                WHITE
                            },
                        )
                        .width(Fill)
                        .padding(0),
                    );
                }

                let mut details = column![].spacing(8);
                match rows.selected(t.interaction, total) {
                    Some(pos) if pos < archive_len => {
                        if let Some(e) = archive.get(pos) {
                            for (k, v) in [
                                ("Host", &e.full_id),
                                ("DNS type", &e.query_type),
                                ("Recorded request", &e.raw_request),
                                ("Recorded response", &e.raw_response),
                            ] {
                                if !v.is_empty() {
                                    details = details.push(bold(k)).push(mono(v));
                                }
                            }
                        }
                    }
                    Some(pos) => match t.collaborator.live_row(pos - archive_len) {
                        Some(entry) => {
                            // Description phrased like the legacy tab, then the
                            // per-protocol raw sections.
                            details = details
                                .push(bold("description"))
                                .push(mono(collaborator::description(entry)));
                            if entry.is_dns() {
                                details = details
                                    .push(bold("DNS query"))
                                    .push(mono(or_none(&entry.raw_request, "query")));
                            } else if entry.is_http() {
                                details = details
                                    .push(bold("Request to Collaborator"))
                                    .push(mono(or_none(&entry.raw_request, "request")))
                                    .push(bold("Response from Collaborator"))
                                    .push(mono(or_none(&entry.raw_response, "response")));
                            } else {
                                details = details
                                    .push(bold("Interaction"))
                                    .push(mono(or_none(&entry.raw_request, "data")));
                                if !entry.raw_response.trim().is_empty() {
                                    details = details
                                        .push(bold("Response"))
                                        .push(mono(&entry.raw_response));
                                }
                            }
                        }
                        None => details = details.push(title("Your interactions will appear here")),
                    },
                    None => {
                        details = details.push(title("Your interactions will appear here"));
                        details = details.push(mono(
                            "\"Copy to clipboard\" makes Collaborator payloads for you to use in your testing",
                        ));
                    }
                }

                let chips = t.collaborator.protocols;
                let chip_button = |index: usize| {
                    let name = collaborator::PROTOCOLS[index];
                    let label = if chips[index] {
                        format!("{name} \u{2713}")
                    } else {
                        name.to_owned()
                    };
                    btn(
                        label,
                        M::Tool(E::Collab(collaborator::Event::Protocol(index))),
                    )
                };
                let mut top_bar = row![
                    text("Payloads to generate:"),
                    field("", &t.collaborator.count, |s| {
                        M::Tool(E::Collab(collaborator::Event::Count(s)))
                    })
                    .width(48),
                    primary(
                        if t.collaborator.registering {
                            "Registering..."
                        } else {
                            "Copy to clipboard"
                        },
                        M::Tool(E::Collab(collaborator::Event::Mint))
                    ),
                    checkbox(t.collaborator.include_location)
                        .label("Include Collaborator server location")
                        .size(16)
                        .on_toggle(|v| M::Tool(E::Collab(collaborator::Event::IncludeLocation(v)))),
                    space().width(10),
                    btn(
                        if t.collaborator.polling_now {
                            "Polling..."
                        } else {
                            "Poll now"
                        },
                        M::Tool(E::Collab(collaborator::Event::PollNow))
                    ),
                    checkbox(t.collaborator.auto)
                        .label("Polling automatically")
                        .size(16)
                        .on_toggle(|v| M::Tool(E::Collab(collaborator::Event::Auto(v)))),
                    text(t.collaborator.status_text()),
                ]
                .spacing(10);
                if !t.collaborator.payload.is_empty() {
                    top_bar = top_bar
                        .push(row![text("Payload:"), mono(&t.collaborator.payload)].spacing(8));
                }
                column![
                    top_bar.wrap(),
                    row![
                        text("Filter"),
                        chip_button(0),
                        chip_button(1),
                        chip_button(2),
                        field("Filter", &self.search, M::Search),
                        btn("Import interaction JSON", M::File(F::Interactions)),
                        btn("Clear", M::Tool(E::Collab(collaborator::Event::Clear))),
                    ]
                    .spacing(8),
                    header(&[
                        ("#", 1),
                        ("Time", 3),
                        ("Type", 2),
                        ("Payload", 5),
                        ("Source IP", 3)
                    ]),
                    scrollable(list.push(spacer(remaining)))
                        .id(INTERACTION_LIST)
                        .height(VISIBLE_ROWS as f32 * f32::from(ROW_HEIGHT))
                        .on_scroll(|v| M::Tool(E::InteractionScroll(v.absolute_offset().y))),
                    hline(),
                    scrollable(details)
                ]
                .spacing(7)
                .into()
            }
            Tab::Intruder if !t.workspace.results => return self.intruder_view(),
            Tab::Intruder => t
                .archive
                .view(self.settings.store.current.zebra, self.width / self.zoom),
            Tab::Mcp => return t.mcp.view(),
            Tab::Discover => return self.discover(),
            _ => unreachable!("history and dashboard are routed by the shell"),
        };
        container(content)
            .padding(15)
            .height(Fill)
            .width(Fill)
            .into()
    }
}

/// A table cell whose text can be bold, for unread live arrivals
/// (The original implementation renders unviewed rows with the bold font).
fn cell_font<'a>(
    value: impl text::IntoFragment<'a>,
    share: u16,
    height: u16,
    bold: bool,
) -> Container<'a, Message> {
    let mut text = label(value).wrapping(text::Wrapping::None);
    if bold {
        text = text.font(BOLD);
    }
    container(text)
        .padding([0, 5])
        .height(f32::from(height))
        .width(iced::Length::FillPortion(share))
        .clip(true)
        .align_y(iced::Center)
}

/// The legacy tab's placeholder for a raw section with no content.
fn or_none(raw: &str, what: &str) -> String {
    if raw.trim().is_empty() {
        format!("(no raw {what} recorded for this interaction)")
    } else {
        raw.to_owned()
    }
}

#[test]
fn collaborator_window_keeps_selection_and_limits_rendered_rows() {
    let mut app = App::default();
    app.go(Tab::Collaborator, 0);
    app.project.interactions = (0..5000)
        .map(|i| kibo::collaborator::Interaction {
            full_id: format!("Row {i}"),
            ..Default::default()
        })
        .collect();
    let total = app.project.interactions.len();
    let _ = app.update(M::Tool(E::Interaction(17)));
    for top in [0, 2500, total - VISIBLE_ROWS] {
        let y = top as f32 * f32::from(ROW_HEIGHT);
        let _ = app.update(M::Tool(E::InteractionScroll(y)));
        let rows = &app.tools.interaction_rows;
        let range = rows.visible(total);
        assert!(range.len() <= 3 * VISIBLE_ROWS);
        assert!(range.contains(&top) && range.contains(&(top + VISIBLE_ROWS - 1)));
        assert_eq!(rows.index(top, total), total - 1 - top);
        assert_eq!(rows.selected(17, total), Some(17));
    }
    let _ = app.update(M::Search("row 49".into()));
    let rows = &app.tools.interaction_rows;
    assert_eq!(rows.scroll, 0.);
    assert_eq!(rows.len(total), 111);
    assert_eq!(rows.selected(17, total), Some(4999));
    assert_eq!(rows.selected(49, total), Some(49));
    let _ = app.update(settings::Page::Proxy.open());
    let id = app.settings.id.unwrap();
    let _ = app.update(settings::Page::Collaborator.open());
    assert_eq!(app.settings.id, Some(id));
    drop(app.window_view(app.main_window));
    drop(app.window_view(id));
    let _ = app.update(M::Close(id));
    assert_eq!(app.tab, Tab::Collaborator);
    assert_eq!(app.tools.interaction_rows.len(total), 111);
    let _ = app.update(M::Search("no matches".into()));
    assert!(app.tools.interaction_rows.visible(total).is_empty());
    assert_eq!(app.tools.interaction_rows.selected(17, total), None);
    app.go(Tab::Dashboard, 0);
    app.go(Tab::Collaborator, 0);
    assert_eq!(app.tools.interaction_rows.len(total), total);
}

#[test]
fn collaborator_tab_merges_live_arrivals_with_the_saved_archive() {
    use kibo::oast::interaction::Interaction as Live;
    let mut app = App::default();
    app.go(Tab::Collaborator, 0);
    app.project
        .interactions
        .push(kibo::collaborator::Interaction {
            protocol: "dns".into(),
            full_id: "archive1.oast.pro".into(),
            remote_address: "9.9.9.9".into(),
            timestamp: "2026-01-01 00:00:00".into(),
            ..Default::default()
        });
    app.tools.collaborator.seed_live(vec![
        Live::new("dns", "live1.oast.pro", "1.1.1.1", "t1", "", "", "A"),
        Live::new("http", "live2.oast.pro", "2.2.2.2", "t2", "", "", ""),
    ]);
    let total = 3;
    // Ascending positions: archive(0), live oldest(1), live newest(2); the
    // table renders newest first, so the top row is live2.
    let rows = &app.tools.interaction_rows;
    assert_eq!(rows.index(0, total), 2);
    assert_eq!(rows.index(2, total), 0);

    // Selecting the top row marks that live arrival read.
    let _ = app.update(M::Tool(E::Interaction(2)));
    assert_eq!(app.tools.interaction, 2);
    assert!(!app.tools.collaborator.is_unread(1));
    assert!(app.tools.collaborator.is_unread(0));

    // Search matches live rows too; the fallback selection is the newest hit.
    let _ = app.update(M::Search("live2".into()));
    assert_eq!(app.tools.interaction_rows.len(total), 1);
    assert_eq!(app.tools.interaction_rows.selected(0, total), Some(2));

    // The HTTP chip keeps only the matching protocol.
    let _ = app.update(M::Search("".into()));
    let _ = app.update(M::Tool(E::Collab(collaborator::Event::Protocol(0))));
    assert_eq!(
        app.tools.interaction_rows.filtered.as_deref(),
        Some([2].as_slice())
    );

    // Clear drops the live arrivals and their read marks, keeping the archive.
    let _ = app.update(M::Tool(E::Collab(collaborator::Event::Clear)));
    assert_eq!(app.tools.collaborator.live_len(), 0);
    assert!(app.tools.interaction_rows.filtered.is_none());
    assert_eq!(app.tools.collaborator.status_text(), "not started");
}
