//! The Target reference uses observations from reports saved in this project.
use super::{App, Event, FileAction, Issue, M, Tab, View, split};
use crate::{discover::Resource, message_view, widgets::*};
use iced::{
    Center, Fill, Length, Task, keyboard,
    widget::{column, *},
};
use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

const ROW: u16 = 23;
const LIST: &str = "target-definitions";
const DETAIL: &str = "target-definition-detail";

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Sort {
    Name,
    Severity,
    #[default]
    Index,
}

#[derive(Clone, Debug)]
pub enum Action {
    Load,
    Select(usize),
    Sort(Sort),
    Width(Option<f32>),
    Scroll(f32),
    Move(bool),
    Copy,
}

fn send(action: Action) -> M {
    M::Traffic(Event::Definition(action))
}

#[derive(Default)]
pub(super) struct Catalog {
    reference: Vec<Issue>,
    error: String,
    pub(super) selected: Option<usize>,
    sort: Sort,
    reverse: bool,
    width: Option<f32>,
    scroll: f32,
}

struct Definition<'a> {
    first: usize,
    id: Option<u32>,
    issue: &'a Issue,
    level: &'a str,
}

fn number(s: &str) -> Option<u32> {
    let s = s.trim();
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| *n > 0)
}
fn weight(level: &str) -> usize {
    if level == "Varies" {
        4
    } else {
        severity(level)
    }
}

// Accept a local rule list or a snapshot containing separate collections.
// References live only in this view and never count as project findings.
fn read_catalog(data: &[u8]) -> kibo::Result<Vec<Issue>> {
    use serde_json::Value;
    let doc: Value = serde_json::from_slice(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data))?;
    let mut catalog = Vec::new();
    for (key, kind) in [
        ("activeScanners", "active"),
        ("passiveScanners", "passive"),
        ("scanners", ""),
    ] {
        let list = if key == "scanners" && doc.is_array() {
            Some(&doc)
        } else {
            doc.get(key)
        };
        let Some(list) = list else { continue };
        for rule in list.as_array().ok_or("Expected a list of definitions.")? {
            let code = |key: &str| {
                let value = &rule[key];
                if let Some(text) = value.as_str() {
                    number(text)
                } else {
                    value
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&n| n > 0)
                }
            };
            let title = rule["name"].as_str().unwrap_or_default().trim();
            let id = code("id").ok_or("A definition is missing its numeric ID.")?;
            if title.is_empty() {
                return Err("A definition is missing its name.".into());
            }
            let fallback = match rule["type"].as_str().unwrap_or(kind) {
                "passive" => {
                    "A passive scan rule. This definition describes an observation from recorded traffic."
                }
                "active" => {
                    "An active scan rule. This definition describes a check performed by the reporting engine."
                }
                _ => "",
            };
            catalog.push(Issue {
                title: title.into(),
                zap_plugin_id: id.to_string(),
                cwe: code("cweId").map_or_else(String::new, |c| format!("CWE-{c}")),
                wasc: code("wascId").map_or_else(String::new, |c| format!("WASC-{c}")),
                background: rule["description"].as_str().unwrap_or(fallback).into(),
                ..Default::default()
            });
        }
    }
    if catalog.is_empty() {
        return Err("Choose a JSON list of definitions with id and name fields.".into());
    }
    Ok(catalog)
}

impl Catalog {
    pub(super) fn reset(&mut self) {
        self.selected = None;
        self.scroll = 0.;
        self.error.clear();
    }
    fn rows<'a>(&'a self, issues: impl Iterator<Item = &'a Issue>) -> Vec<Definition<'a>> {
        let mut groups = BTreeMap::new();
        for (first, issue) in self.reference.iter().chain(issues).enumerate() {
            let id = number(&issue.zap_plugin_id);
            let key = if id.is_some() {
                (id, "", "")
            } else {
                (None, issue.title.trim(), issue.cwe.trim())
            };
            let row = groups.entry(key).or_insert(Definition {
                first,
                id,
                issue,
                level: "Varies",
            });
            if row.issue.background.is_empty() && !issue.background.is_empty() {
                row.issue = issue;
            }
            let level = issue.severity.trim();
            if id.is_some()
                && !level.is_empty()
                && !level.eq_ignore_ascii_case("unknown")
                && severity(level) < weight(row.level)
            {
                row.level = level;
            }
        }
        let mut rows: Vec<_> = groups.into_values().collect();
        match self.sort {
            Sort::Index => rows.sort_by_key(|r| (r.id.unwrap_or(u32::MAX), r.first)),
            Sort::Severity => rows.sort_by_key(|r| (weight(r.level), r.first)),
            Sort::Name => rows.sort_by_cached_key(|r| r.issue.title.to_lowercase()),
        }
        if self.reverse {
            rows.reverse();
        }
        rows
    }

    fn selected_index(&self, rows: &[Definition<'_>]) -> usize {
        self.selected
            .and_then(|id| rows.iter().position(|r| r.first == id))
            .unwrap_or(0)
    }
}

impl App {
    pub(crate) fn definition_key(&self, event: &keyboard::Event) -> Option<M> {
        use keyboard::{Key, key::Named};
        let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
            return None;
        };
        match key.as_ref() {
            Key::Named(k @ (Named::ArrowUp | Named::ArrowDown)) if modifiers.is_empty() => {
                Some(send(Action::Move(k == Named::ArrowDown)))
            }
            Key::Character("c")
                if modifiers.command() && !modifiers.alt() && !modifiers.shift() =>
            {
                Some(send(Action::Copy))
            }
            _ => None,
        }
    }

    fn list_height(&self) -> f32 {
        (self.workspace_height() - 259.).max(80.)
    }
    pub(super) fn definition_event(&mut self, action: Action) -> Task<M> {
        let state = &mut self.traffic.definitions;
        let at = match action {
            Action::Load => {
                let Some(path) = rfd::FileDialog::new()
                    .set_title("Load issue definitions")
                    .add_filter("Definitions (JSON)", &["json"])
                    .pick_file()
                else {
                    return Task::none();
                };
                match kibo::read_local(&path).and_then(|bytes| read_catalog(&bytes)) {
                    Ok(items) => {
                        state.reference = items;
                        state.reset();
                        0
                    }
                    Err(err) => {
                        state.error = format!("Could not load definitions. {err}");
                        return Task::none();
                    }
                }
            }
            Action::Scroll(y) => {
                state.scroll = y;
                return Task::none();
            }
            Action::Width(width) => {
                state.width = width;
                return Task::none();
            }
            Action::Select(id) => {
                state.selected = Some(id);
                return operation::snap_to(DETAIL, operation::RelativeOffset::START);
            }
            Action::Move(_) | Action::Copy | Action::Sort(_) => {
                let state = &self.traffic.definitions;
                let rows = state.rows(self.issues());
                if rows.is_empty() {
                    return Task::none();
                }
                let at = state.selected_index(&rows);
                if matches!(action, Action::Copy) {
                    let r = &rows[at];
                    return iced::clipboard::write(format!(
                        "{}\t{}\t{}",
                        r.issue.title,
                        r.level,
                        r.id.map(|i| i.to_string()).unwrap_or_default()
                    ));
                }
                let selected = match action {
                    Action::Move(true) => (at + 1).min(rows.len() - 1),
                    Action::Move(false) => at.saturating_sub(1),
                    _ => at,
                };
                self.traffic.definitions.selected = Some(rows[selected].first);
                if let Action::Sort(col) = action {
                    let state = &mut self.traffic.definitions;
                    state.reverse = state.sort == col && !state.reverse;
                    state.sort = col;
                    let state = &self.traffic.definitions;
                    state.selected_index(&state.rows(self.issues()))
                } else {
                    selected
                }
            }
        };
        let state = &self.traffic.definitions;
        let row = f32::from(ROW);
        let top = at as f32 * row;
        let bottom = (top + row - self.list_height()).max(0.);
        let y = state.scroll.clamp(bottom, top);
        self.traffic.definitions.scroll = y;
        Task::batch([
            operation::snap_to(DETAIL, operation::RelativeOffset::START),
            operation::scroll_to(LIST, operation::AbsoluteOffset { x: 0., y }),
        ])
    }

    pub(super) fn definitions(&self) -> View<'_> {
        let state = &self.traffic.definitions;
        let rows = state.rows(self.issues());
        let active = state.selected_index(&rows);
        let current = rows.get(active);
        let open = current
            .and_then(|r| r.id)
            .map(|n| M::Resource(Resource::Definition(n)));
        let color = if open.is_some() {
            INK
        } else {
            iced::Color::from_rgb8(107, 107, 107)
        };
        let browser = control(
            row![
                glyph("\u{e774}", "◎", 14.).tone(color),
                label("Open in browser").tone(color)
            ]
            .align_y(Center)
            .spacing(8),
            M::Ignore,
            HEAD,
        )
        .on_press_maybe(open)
        .width(147);
        let head = column![
            row![
                title("Issue definitions").size(17),
                space().width(Fill),
                btn("Load definitions...", send(Action::Load)),
                btn("View findings", M::Go(Tab::Dashboard, 2)),
                browser
            ]
            .spacing(8)
            .align_y(Center),
            if state.error.is_empty() {
                label("Issue definitions from the local catalog and project findings.")
            } else {
                label(&state.error).tone(SEVERITIES[0])
            }
        ]
        .spacing(4)
        .height(59);

        let width = (self.width / self.zoom - 22.).max(540.);
        let left = state
            .width
            .unwrap_or(514.)
            .clamp(300., (width - 280.).max(300.));
        let header = |name: &str, sort, width: Length| {
            let mark = if state.sort != sort {
                ""
            } else if state.reverse {
                "  ▾"
            } else {
                "  ▴"
            };
            control(
                cell(format!("{name}{mark}"), 1, 26),
                send(Action::Sort(sort)),
                HEAD,
            )
            .padding(0)
            .width(width)
        };
        let headers = row![
            header("Name", Sort::Name, Fill),
            vline(),
            header("Typical severity", Sort::Severity, Length::Fixed(118.)),
            vline(),
            header("Type index", Sort::Index, Length::Fixed(96.))
        ]
        .height(26);

        let height = f32::from(ROW);
        let start = ((state.scroll / height) as usize)
            .saturating_sub(8)
            .min(rows.len());
        let end = (start + (self.height / self.zoom / height).ceil() as usize + 16).min(rows.len());
        let mut list = column![].width(Fill);
        if start > 0 {
            list = list.push(space().height(start as f32 * height));
        }
        for (index, r) in rows.iter().enumerate().take(end).skip(start) {
            let bg = if active == index {
                SELECTED
            } else if index % 2 == 1 {
                BG
            } else {
                WHITE
            };
            let line = row![
                cell(&r.issue.title, 1, ROW),
                cell(r.level, 1, ROW).width(119),
                cell(r.id.map(|n| n.to_string()).unwrap_or_default(), 1, ROW).width(96)
            ];
            list = list.push(
                control(line, send(Action::Select(r.first)), bg)
                    .width(Fill)
                    .padding(0),
            );
        }
        if end < rows.len() {
            list = list.push(space().height((rows.len() - end) as f32 * height));
        }
        let table = column![
            headers,
            hline(),
            scrollable(list)
                .id(LIST)
                .on_scroll(|v| send(Action::Scroll(v.absolute_offset().y)))
                .width(Fill)
                .height(Fill)
        ]
        .width(left);
        let details = match current {
            Some(row) => description(row),
            None => column![
                title("No issue definitions"),
                label("Load a JSON catalog or import a findings report to view issue descriptions and classifications."),
                link("Import findings", M::File(FileAction::Issues))
            ].spacing(10).into(),
        };
        let panel = scrollable(container(details).width(Fill).padding([12, 14]))
            .width(Fill)
            .height(Fill)
            .id(DETAIL);
        let divider = split::resize_handle(left, false, false, |w| send(Action::Width(w)));
        let body = row![
            paper(table, WHITE).height(Fill),
            vline(),
            divider,
            vline(),
            panel
        ];
        column![
            head,
            paper(paper(body, BG), LINE)
                .padding(1)
                .width(Fill)
                .height(Fill)
        ]
        .padding(10)
        .height(Fill)
        .into()
    }
}

fn description<'a>(r: &Definition<'a>) -> View<'a> {
    let issue = r.issue;
    let background = if issue.background.trim().is_empty() {
        "No description was included in the report.".to_owned()
    } else if issue.background.trim_start().starts_with('<') {
        message_view::render_html(&issue.background)
    } else {
        issue.background.clone()
    };
    let mut body = column![
        title(&issue.title),
        column![bold("Description"), label(background)].spacing(6)
    ]
    .spacing(17);
    let mut references = column![bold("References")].spacing(6);
    if let Some(id) = r.id {
        references = references.push(link(
            "•  The scan engine's page for this rule",
            M::Resource(Resource::Definition(id)),
        ));
    }
    if !issue.references.is_empty() {
        references = references.push(label(&issue.references));
    }
    if r.id.is_some() || !issue.references.is_empty() {
        body = body.push(references);
    }

    if !issue.cwe.is_empty() || !issue.wasc.is_empty() || !issue.classifications.is_empty() {
        let mut classes = column![bold("Vulnerability classifications")].spacing(6);
        if let Some(n) = number(issue.cwe.trim_start_matches("CWE-")) {
            classes = classes.push(link(format!("•  CWE-{n}"), M::Resource(Resource::Cwe(n))));
        } else if !issue.cwe.is_empty() {
            classes = classes.push(label(&issue.cwe));
        }
        for value in [&issue.wasc, &issue.classifications] {
            if !value.is_empty() {
                classes = classes.push(label(format!("•  {value}")));
            }
        }
        body = body.push(classes);
    }
    body = body.push(column![bold("Typical severity"), label(r.level)].spacing(6));
    if let Some(id) = r.id {
        body = body.push(column![bold("Type index"), label(id.to_string())].spacing(6));
    }
    body.into()
}
