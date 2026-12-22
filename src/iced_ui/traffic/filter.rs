//! Staged history, Organizer and site map filters. Quick search stays independent.
use super::*;
use iced::widget::column;
use kibo::core::history_filter::{ContentSearch, FilterScript};
use kibo::proxy::history_filter::DEFAULT_SCRIPT;

const EXAMPLES: &[(&str, &str)] = &[
    ("Has response", "return requestResponse.hasResponse();"),
    ("No response", "return !requestResponse.hasResponse();"),
    (
        "HTTP errors",
        "return requestResponse.hasResponse() && requestResponse.response().statusCode() >= 400;",
    ),
    (
        "Method",
        r#"return requestResponse.request().method().equals("POST");"#,
    ),
    (
        "Path prefix",
        r#"return requestResponse.request().path().startsWith("/api/");"#,
    ),
    (
        "URL contains",
        r#"return requestResponse.request().url().contains("example");"#,
    ),
    (
        "Has parameters",
        "return !requestResponse.request().parameters().isEmpty();",
    ),
];

#[cfg(test)]
mod tests;

pub(crate) use kibo::core::history_filter::ProxyHistory;
use kibo::core::history_filter::STATIC_EXTENSIONS;

#[derive(Clone, Default)]
struct Draft {
    script_mode: bool,
    groups: organizer::Groups,
    filter: HistoryFilter,
    scope: bool,
    include: bool,
    exclude: bool,
    term: String,
    regex: bool,
    case: bool,
    negative: bool,
}

impl Draft {
    fn from_filter(filter: &HistoryFilter, scope: bool) -> Self {
        let mut d = Self {
            filter: filter.clone(),
            scope,
            ..Default::default()
        };
        if let Some(search) = d.filter.content.take() {
            let (term, regex, case, negative) = search.options();
            d.term = term.into();
            d.regex = regex;
            d.case = case;
            d.negative = negative;
        }
        let f = &mut d.filter;
        d.include = !f.include_extensions.is_empty();
        d.exclude = !f.exclude_extensions.is_empty();
        if !d.include {
            f.include_extensions = "asp,aspx,jsp,php".into()
        }
        if !d.exclude {
            f.exclude_extensions = STATIC_EXTENSIONS.into()
        }
        d
    }

    fn applied(&self) -> Result<HistoryFilter, regex::Error> {
        let mut filter = self.filter.clone();
        if !self.include {
            filter.include_extensions.clear()
        }
        if !self.exclude {
            filter.exclude_extensions.clear()
        }
        if !self.term.trim().is_empty() {
            filter.content = Some(ContentSearch::new(
                &self.term,
                self.regex,
                self.case,
                self.negative,
            )?);
        }
        Ok(filter)
    }
}

#[derive(Default)]
pub(super) struct Dialog {
    tools: Vec<String>,
    opened: Draft,
    opened_source: String,
    source: text_editor::Content,
    draft: Draft,
    error: String,
}

#[derive(Clone, Copy, Debug)]
pub enum Toggle {
    Scope,
    Parameterised,
    Hide404,
    Notes,
    Highlight,
    Include,
    Exclude,
    Regex,
    Case,
    Negative,
    Review(usize),
    Status(Status),
    Mime(Mime),
}
#[derive(Clone, Debug)]
pub enum Action {
    Mode(bool),
    Convert,
    Example(&'static str),
    Edit(text_editor::Action),
    Set(Toggle, bool),
    Tool(String, bool),
    Term(String),
    Extensions(bool, String),
    All(bool),
    Revert,
    Apply(bool),
}
use self::Action as A;
use Toggle as T;

fn send(a: A) -> M {
    M::Traffic(E::Filter(a))
}

// Compact selectors can choose one category. Preserve that selection when
// the user checks a second category in the full dialog.
fn set_visible<V: Copy + PartialEq>(
    items: &[(&str, V)],
    only: &mut V,
    hidden: &mut Vec<V>,
    value: V,
    show: bool,
) {
    let any = items[0].1;
    if *only != any {
        *hidden = items[1..]
            .iter()
            .filter_map(|&(_, v)| (v != *only).then_some(v))
            .collect();
        *only = any;
    }
    hidden.retain(|&v| v != value);
    if !show {
        hidden.push(value)
    }
}

impl Traffic {
    pub(super) fn scope_for(&self, tab: Tab) -> bool {
        if tab == Tab::Organizer {
            self.organizer.scope
        } else if tab == Tab::Proxy {
            self.proxy_history.scope_only
        } else {
            self.scope_only
        }
    }
    pub(super) fn scope_for_mut(&mut self, tab: Tab) -> &mut bool {
        if tab == Tab::Organizer {
            &mut self.organizer.scope
        } else if tab == Tab::Proxy {
            &mut self.proxy_history.scope_only
        } else {
            &mut self.scope_only
        }
    }

    pub(super) fn filter_for(&self, tab: Tab) -> &HistoryFilter {
        match tab {
            Tab::Proxy => &self.proxy_history.filter,
            Tab::Organizer => &self.organizer.filter,
            _ => &self.filters,
        }
    }

    pub(super) fn filter_for_mut(&mut self, tab: Tab) -> &mut HistoryFilter {
        match tab {
            Tab::Proxy => &mut self.proxy_history.filter,
            Tab::Organizer => &mut self.organizer.filter,
            _ => &mut self.filters,
        }
    }
}

impl App {
    pub(crate) fn open_history_filter(&mut self) {
        let t = &self.traffic;
        let mut draft = Draft::from_filter(t.filter_for(self.tab), t.scope_for(self.tab));
        let tools = if self.tab == Tab::Organizer {
            draft.groups = t.organizer.groups.clone();
            self.organizer_tools()
        } else {
            Vec::new()
        };
        let mut source = DEFAULT_SCRIPT;
        let mut error = String::new();
        if self.tab == Tab::Proxy {
            draft.script_mode = t.proxy_history.script_mode;
            source = t.proxy_history.script.source();
            if draft.script_mode {
                error = t.proxy_history.script.error().unwrap_or_default().into();
            }
        }
        self.traffic.filter_dialog = Dialog {
            tools,
            opened_source: source.into(),
            source: text_editor::Content::with_text(source),
            opened: draft.clone(),
            draft,
            error,
        };
    }

    pub(super) fn filter_action(&mut self, action: Action) {
        if self.popup != Some(Popup::Filter) {
            return;
        }
        let dialog = &mut self.traffic.filter_dialog;
        dialog.error.clear();
        let d = &mut dialog.draft;
        let f = &mut d.filter;
        match action {
            A::Mode(on) => d.script_mode = self.tab == Tab::Proxy && on,
            A::Edit(action) => dialog.source.perform(action),
            A::Example(source) => dialog.source = text_editor::Content::with_text(source),
            A::Convert => match d.applied() {
                Ok(filter) => {
                    dialog.source = text_editor::Content::with_text(&filter.to_script(d.scope));
                    d.script_mode = true;
                }
                Err(_) => dialog.error = "Correct the search regex before converting.".into(),
            },
            A::Set(toggle, v) => match toggle {
                T::Scope => d.scope = v,
                T::Review(i) => d.groups.hidden[i] = !v,
                T::Parameterised => f.parameterised_only = v,
                T::Hide404 => f.hide_not_found = v,
                T::Notes => f.notes_only = v,
                T::Highlight => f.highlighted_only = v,
                T::Include => d.include = v,
                T::Exclude => d.exclude = v,
                T::Regex => d.regex = v,
                T::Case => d.case = v,
                T::Negative => d.negative = v,
                T::Status(s) => set_visible(&STATUS, &mut f.status, &mut f.hidden_status, s, v),
                T::Mime(m) => set_visible(&MIME, &mut f.mime, &mut f.hidden_mime, m, v),
            },
            A::Tool(name, show) => {
                if show {
                    d.groups.tools.retain(|n| !n.eq_ignore_ascii_case(&name));
                } else {
                    d.groups.tools.insert(name);
                }
            }
            A::Term(s) => d.term = s,
            A::Extensions(true, s) => {
                f.include_extensions = s;
                d.include = true
            }
            A::Extensions(false, s) => {
                f.exclude_extensions = s;
                d.exclude = true
            }
            A::All(_) if d.script_mode => {
                dialog.source = text_editor::Content::with_text(DEFAULT_SCRIPT)
            }
            A::All(true) => *d = Draft::from_filter(&HistoryFilter::default(), false),
            A::All(false) => {
                f.mime = Mime::Any;
                f.hidden_mime = MIME[1..].iter().map(|&(_, m)| m).collect();
            }
            A::Revert => {
                *d = dialog.opened.clone();
                dialog.source = text_editor::Content::with_text(&dialog.opened_source);
            }
            A::Apply(close) => {
                let script = (self.tab == Tab::Proxy && d.script_mode)
                    .then(|| FilterScript::new(dialog.source.text()));
                if let Some(error) = script.as_ref().and_then(FilterScript::error) {
                    dialog.error = error.into();
                    return;
                }
                let filter = match d.applied() {
                    Ok(f) => f,
                    Err(_) if script.is_some() => self.traffic.proxy_history.filter.clone(),
                    Err(e) => {
                        let error = e.to_string();
                        dialog.error = format!(
                            "Invalid regex. {}",
                            error.lines().last().unwrap_or("Check the search term.")
                        );
                        return;
                    }
                };
                if self.tab == Tab::Proxy {
                    self.traffic.proxy_history.off = false;
                    self.traffic.proxy_history.script_mode = script.is_some();
                    if let Some(script) = script {
                        self.traffic.proxy_history.script = script;
                    }
                } else if self.tab == Tab::Organizer {
                    self.traffic.organizer.groups = d.groups.clone();
                }
                let scope = d.scope;
                *self.traffic.filter_for_mut(self.tab) = filter;
                *self.traffic.scope_for_mut(self.tab) = scope;
                self.traffic.offset = 0;
                self.reset_history_selection();
                if close {
                    self.popup = None
                }
            }
        }
    }

    pub(crate) fn history_filter_dialog(&self) -> View<'_> {
        let panel = &self.traffic.filter_dialog;
        let d = &panel.draft;
        let f = &d.filter;
        let check = |name: &'static str, on: bool, flag: Toggle| {
            checkbox(on)
                .label(name)
                .size(15)
                .text_size(13)
                .on_toggle(move |v| send(A::Set(flag, v)))
        };
        let status = |name, value| {
            check(
                name,
                (f.status == Status::Any || f.status == value) && !f.hidden_status.contains(&value),
                T::Status(value),
            )
        };
        let mime = |name, value| {
            check(
                name,
                (f.mime == Mime::Any || f.mime == value) && !f.hidden_mime.contains(&value),
                T::Mime(value),
            )
        };
        let section = |name: &'static str| column![bold(name), hline()].width(Fill).spacing(8);
        let unanswered = f.status == Status::Any && !f.hidden_status.contains(&Status::NoResponse)
            || f.status == Status::NoResponse;
        let requests = section("Filter by request type")
            .push(check("Show only in-scope items", d.scope, T::Scope))
            .push(
                checkbox(!unanswered)
                    .size(15)
                    .text_size(13)
                    .label(if self.tab == Tab::Target {
                        "Show only requested items"
                    } else {
                        "Hide items without responses"
                    })
                    .on_toggle(|hide| send(A::Set(T::Status(Status::NoResponse), !hide))),
            )
            .push(check(
                "Show only parameterised requests",
                f.parameterised_only,
                T::Parameterised,
            ))
            .push(check("Hide not-found items", f.hide_not_found, T::Hide404));
        let mime_types = section("Filter by MIME type").push(row![
            column![
                mime("HTML", Mime::Html),
                mime("Script", Mime::Script),
                mime("XML", Mime::Xml),
                mime("CSS", Mime::Css),
                mime("Media", Mime::Media)
            ]
            .spacing(8)
            .width(Fill),
            column![
                mime("Other text", Mime::Text),
                mime("Images", Mime::Image),
                mime("JSON", Mime::Json),
                mime("Other binary", Mime::Binary),
                mime("Unknown", Mime::Unknown)
            ]
            .spacing(8)
            .width(Fill)
        ]);
        let codes = section("Filter by status code")
            .push(status("1xx  [informational]", Status::Informational))
            .push(status("2xx  [success]", Status::Success))
            .push(status("3xx  [redirection]", Status::Redirect))
            .push(status("4xx  [request error]", Status::ClientError))
            .push(status("5xx  [server error]", Status::ServerError));
        let search = section("Filter by search term")
            .push(
                field("Request and response", &d.term, |s| send(A::Term(s)))
                    .on_submit(send(A::Apply(true))),
            )
            .push(check("Regex", d.regex, T::Regex))
            .push(check("Case sensitive", d.case, T::Case))
            .push(check("Negative search", d.negative, T::Negative));
        let extensions = section("Filter by file extension")
            .push(check("Show only", d.include, T::Include))
            .push(
                field("Extensions to include", &f.include_extensions, |s| {
                    send(A::Extensions(true, s))
                })
                .on_submit(send(A::Apply(true))),
            )
            .push(check("Hide", d.exclude, T::Exclude))
            .push(
                field("Extensions to hide", &f.exclude_extensions, |s| {
                    send(A::Extensions(false, s))
                })
                .on_submit(send(A::Apply(true))),
            );
        let annotations = section("Filter by annotation")
            .push(check("Show only items with notes", f.notes_only, T::Notes))
            .push(check(
                "Show only highlighted items",
                f.highlighted_only,
                T::Highlight,
            ));
        let mut top = row![requests, mime_types, codes].spacing(20);
        let mut bottom = row![search, extensions, annotations].spacing(20);
        let mut grid = column![].spacing(20);
        if self.tab == Tab::Organizer {
            let mut tools = section("Filter by tool");
            for pair in panel.tools.chunks(2) {
                let mut line = row![].spacing(5);
                for name in pair {
                    let visible = !d.groups.tools.iter().any(|t| t.eq_ignore_ascii_case(name));
                    line = line.push(
                        checkbox(visible)
                            .label(name.as_str())
                            .text_size(13)
                            .size(15)
                            .width(Fill)
                            .on_toggle(move |on| send(A::Tool(name.clone(), on))),
                    );
                }
                tools = tools.push(line);
            }
            let mut statuses = section("Filter by status");
            for pair in organizer::STATUS_ORDER.chunks(2) {
                let mut line = row![].spacing(5);
                for &i in pair {
                    line = line
                        .push(check(REVIEW[i].0, !d.groups.hidden[i], T::Review(i)).width(Fill));
                }
                statuses = statuses.push(line);
            }
            if self.width / self.zoom >= 1120. {
                top = top.push(tools);
                bottom = bottom.push(statuses);
            } else {
                grid = grid.push(row![tools, statuses].spacing(20));
            }
        }
        let grid = if self.tab == Tab::Proxy {
            let mut modes = row![
                radio("Settings mode", false, Some(d.script_mode), |on| send(
                    A::Mode(on)
                ))
                .size(15)
                .text_size(13),
                radio("Script mode", true, Some(d.script_mode), |on| send(
                    A::Mode(on)
                ))
                .size(15)
                .text_size(13),
                space().width(Fill)
            ]
            .spacing(16)
            .align_y(Center);
            if d.script_mode {
                let examples = pick_list(
                    EXAMPLES.iter().map(|e| e.0).collect::<Vec<_>>(),
                    None::<&str>,
                    |name| {
                        EXAMPLES
                            .iter()
                            .find(|e| e.0 == name)
                            .map_or(M::Ignore, |e| send(A::Example(e.1)))
                    },
                )
                .placeholder("Insert example")
                .text_size(13)
                .padding(5);
                modes = modes.push(examples);
                column![
                    modes,
                    label("Return true to show a row. URL search still applies. Only read-only filter expressions are supported."),
                    crate::shortcuts::editor(&panel.source,|a|send(A::Edit(a))).height(230).size(13).font(iced::Font::MONOSPACE),
                    label("Apply to update the table. Save the project to keep this filter.")
                ].spacing(10)
            } else {
                modes = modes.push(btn("Convert to script", send(A::Convert)));
                grid.push(modes).push(top).push(bottom)
            }
        } else {
            grid.push(top).push(bottom)
        };
        // Keep the footer visible on smaller windows, including validation errors.
        let reserved = if panel.error.is_empty() { 130. } else { 175. };
        let form_height = (self.height / self.zoom - reserved).max(180.);
        let mut form = column![
            container(scrollable(grid).height(iced::Length::Shrink)).max_height(form_height)
        ]
        .spacing(10);
        if !panel.error.is_empty() {
            form = form.push(label(&panel.error).tone(SEVERITIES[0]));
        }
        form.push(hline())
            .push(
                row![
                    btn("Show all", send(A::All(true))),
                    (!d.script_mode).then(|| btn("Hide all", send(A::All(false)))),
                    btn("Revert changes", send(A::Revert)),
                    space().width(Fill),
                    btn("Cancel", M::Dismiss),
                    btn("Apply", send(A::Apply(false))),
                    primary("Apply & close", send(A::Apply(true)))
                ]
                .spacing(7)
                .align_y(Center),
            )
            .into()
    }
}
