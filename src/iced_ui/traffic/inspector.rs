//! Inspector shared by the request and response editors.
use super::*;
use iced::widget::column;
use kibo::core::{
    bytes::PayloadEncoding,
    message_inspector::{RequestFields, Rows, headers},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

mod edit;
mod selection;
pub(super) use edit::FieldEdit;
pub use edit::{FieldAction, Owner};
use edit::{FieldPreview, Form};
pub use selection::Action;
pub(super) use selection::Selection;
#[cfg(test)]
mod tests;

const OFFLOAD_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct ParsedFields {
    request: Option<RequestFields>,
    reply: Option<Rows>,
}

/// Iced can clone messages. Transfer computed Inspector rows only once.
#[derive(Clone)]
pub(crate) struct PreparedFields(Arc<Mutex<Option<ParsedFields>>>);

impl std::fmt::Debug for PreparedFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedFields")
    }
}

enum RequestInput {
    Draft(String),
    Stored {
        raw: String,
        encoding: PayloadEncoding,
        charset: message_view::BodyCharset,
    },
}

struct InspectorInput {
    request: Option<RequestInput>,
    reply: Option<String>,
}

impl InspectorInput {
    fn parse(self) -> ParsedFields {
        let request = self.request.map(|input| match input {
            RequestInput::Draft(text) => RequestFields::parse(&text),
            RequestInput::Stored {
                raw,
                encoding,
                charset,
            } => {
                let text = charset.display_http(&raw, encoding);
                RequestFields::parse(&text)
            }
        });
        let reply = self.reply.map(|text| headers(&text));
        ParsedFields { request, reply }
    }
}

#[derive(PartialEq)]
enum Source {
    History(usize),
    Organizer(usize),
    Live(u64),
}

#[derive(Default)]
pub(super) struct Fields {
    entry: Option<Source>,
    charset: message_view::BodyCharset,
    draft: Option<String>,
    reply: Option<String>,
    rows: [Rows; 7],
    detail: Option<(usize, usize)>,
    preview: Option<FieldPreview>,
    protocol: String,
    form_body: bool,
    owner: Option<Owner>,
    edit: Option<Form>,
    error: Option<String>,
    pending: Option<(u64, iced::task::Handle)>,
    queued: Option<(u64, InspectorInput)>,
}

impl Fields {
    fn cancel_pending(&mut self) {
        self.pending = None;
        self.queued = None;
    }

    fn clear_request(&mut self) {
        self.protocol.clear();
        self.form_body = false;
        for section in 1..=5 {
            self.rows[section].clear();
        }
    }

    fn apply_parsed(&mut self, parsed: ParsedFields) {
        if let Some(request) = parsed.request {
            self.protocol = request.protocol;
            self.form_body = request.form;
            self.replace_rows(1, request.attributes);
            self.replace_rows(2, request.query);
            self.replace_rows(3, request.body);
            self.replace_rows(4, request.cookies);
            self.replace_rows(5, request.headers);
        }
        if let Some(response) = parsed.reply {
            self.replace_rows(6, response);
        }
    }

    fn replace_rows(&mut self, section: usize, rows: Rows) {
        if let Some((open, index)) = self.detail
            && open == section
        {
            // A live edit can update a value while its detail is open. Close
            // the detail if a row was inserted, removed or renamed.
            let previous = &self.rows[section];
            if previous.len() == rows.len()
                && let Some((old_name, old_value)) = previous.get(index)
                && let Some((name, value)) = rows.get(index)
                && old_name == name
            {
                if value != old_value {
                    self.preview = Some(FieldPreview::new(value));
                }
            } else {
                self.reset_detail();
            }
        }
        self.rows[section] = rows;
    }

    fn sync(
        &mut self,
        id: Option<Source>,
        entry: Option<&kibo::Entry>,
        draft: Option<&str>,
        reply: Option<&str>,
        charset: &message_view::BodyCharset,
    ) {
        let changed = self.entry != id;
        let request_changed = changed
            || self.draft.as_deref() != draft
            || (draft.is_none() && self.charset != *charset);
        let reply_changed = changed || self.reply.as_deref() != reply;
        if !request_changed && !reply_changed {
            return;
        }
        self.cancel_pending();
        // A form was opened against the previous document. In particular,
        // equal row counts do not guarantee that a duplicate field is the same one.
        if changed || self.edit.is_some() || !matches!(id, Some(Source::Live(_))) {
            self.reset_detail();
        }
        let req_bytes = if request_changed {
            draft
                .map(str::len)
                .or_else(|| entry.map(|e| e.request.len()))
                .unwrap_or(0)
        } else {
            0
        };
        let reply_bytes = if reply_changed {
            reply
                .map(str::len)
                .or_else(|| entry.map(|e| e.response.len()))
                .unwrap_or(0)
        } else {
            0
        };
        if req_bytes.max(reply_bytes) >= OFFLOAD_BYTES {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let token = NEXT.fetch_add(1, Ordering::Relaxed);
            if request_changed {
                self.clear_request();
                self.charset.clone_from(charset);
                self.draft = draft.map(str::to_owned);
            }
            if reply_changed {
                self.rows[6].clear();
                self.reply = reply.map(str::to_owned);
            }
            self.entry = id;
            let request = if request_changed {
                match (draft, entry) {
                    (Some(text), _) => Some(RequestInput::Draft(text.to_owned())),
                    (None, Some(entry)) => Some(RequestInput::Stored {
                        raw: entry.request.clone(),
                        encoding: entry.http_encoding[0],
                        charset: charset.clone(),
                    }),
                    (None, None) => None,
                }
            } else {
                None
            };
            let reply_input = if reply_changed {
                reply
                    .map(str::to_owned)
                    .or_else(|| entry.map(|e| e.response.clone()))
            } else {
                None
            };
            if request.is_some() || reply_input.is_some() {
                self.queued = Some((
                    token,
                    InspectorInput {
                        request,
                        reply: reply_input,
                    },
                ));
            }
            return;
        }
        if request_changed {
            let request = match (draft, entry) {
                (Some(text), _) => RequestFields::parse(text),
                (None, Some(entry)) => {
                    let text = charset.display_http(&entry.request, entry.http_encoding[0]);
                    RequestFields::parse(&text)
                }
                (None, None) => RequestFields::default(),
            };
            self.charset.clone_from(charset);
            self.draft = draft.map(str::to_owned);
            self.apply_parsed(ParsedFields {
                request: Some(request),
                reply: None,
            });
        }
        if reply_changed {
            let response = reply
                .or_else(|| entry.map(|e| e.response.as_str()))
                .map(headers)
                .unwrap_or_default();
            self.replace_rows(6, response);
            self.reply = reply.map(str::to_owned);
        }
        self.entry = id;
    }
}

impl App {
    pub(crate) fn try_schedule_inspector(&mut self) -> Option<Task<M>> {
        let (token, input) = self.traffic.fields.queued.take()?;
        let (task, handle) = Task::perform(
            crate::workers::run(move || PreparedFields(Arc::new(Mutex::new(Some(input.parse()))))),
            move |result| M::InspectorReady(token, result),
        )
        .abortable();
        self.traffic.fields.pending = Some((token, handle.abort_on_drop()));
        Some(task)
    }

    pub(crate) fn inspector_prepared(
        &mut self,
        token: u64,
        result: Result<PreparedFields, &'static str>,
    ) -> Result<(), &'static str> {
        if !self
            .traffic
            .fields
            .pending
            .as_ref()
            .is_some_and(|(id, _)| *id == token)
        {
            return Ok(());
        }
        self.traffic.fields.pending = None;
        if self.inspector_closed() {
            return Ok(());
        }
        let prepared = result?;
        if let Some(parsed) = prepared.0.lock().unwrap().take() {
            self.traffic.fields.apply_parsed(parsed);
            self.traffic
                .fields
                .resume_field(&mut self.traffic.intercept);
        }
        Ok(())
    }
    pub(crate) fn sync_inspector_fields(&mut self, selected: Option<usize>) {
        let editing = self.tab == Tab::Repeater && !self.drafts.original;
        let hidden = self.inspector_closed() || editing && self.socket_tab();
        let owner = if hidden { None } else { self.field_owner() };
        if self.traffic.fields.owner != owner {
            // Refresh the action key after typing while allowing replace_rows
            // to keep an expanded field on the same message visible.
            let same_live = matches!(
                (self.traffic.fields.owner, owner),
                (Some(Owner::Intercept(old, a)), Some(Owner::Intercept(new, b)))
                    if a == b && old.target == new.target
                        && matches!(new.target, intercept::Target::Local(_))
            );
            if !same_live {
                self.traffic
                    .fields
                    .suspend_field(&mut self.traffic.intercept);
                self.traffic.fields.reset_detail();
            } else if self.traffic.fields.edit.is_some() {
                self.traffic.fields.reset_detail();
            }
            self.traffic.fields.owner = owner;
        }
        if hidden {
            self.traffic.fields = Default::default();
            return;
        }
        let charset = &self.settings.store.current.body_charset;
        if self.intercept_page()
            && let Some(item) = self.traffic.intercept.live()
        {
            if item.websocket_frame().is_some() {
                self.traffic.fields = Default::default();
                return;
            }
            let draft = self.traffic.intercept.live_text(item.id);
            let (request, reply) = if item.response {
                // Only the response headers appear in the live field list.
                // Typing in the body must not close an expanded header.
                (None, draft.map(|text| message_view::sections(text).0))
            } else {
                (draft, None)
            };
            self.traffic.fields.sync(
                Some(Source::Live(item.id)),
                Some(&item.entry),
                request,
                reply,
                charset,
            );
            self.traffic
                .fields
                .resume_field(&mut self.traffic.intercept);
            return;
        }
        let local = selected.filter(|_| self.intercept_page());
        let draft = if editing {
            self.project.drafts.get(self.draft).map(String::as_str)
        } else {
            local.and_then(|i| self.traffic.intercept.draft_text(i, false))
        };
        let organizer = &self.traffic.organizer;
        let source = if organizer.showing_copies(self.tab) {
            selected.map(Source::Organizer)
        } else {
            selected.map(Source::History)
        };
        let reply = self
            .drafts
            .http_snapshot(self.live_http_tab())
            .map(|(_, snap)| message_view::sections(&snap.response).0)
            .or_else(|| local.and_then(|i| self.traffic.intercept.draft_text(i, true)));
        self.traffic.fields.sync(
            source,
            selected.and_then(|i| organizer.entries(self.tab, &self.project).get(i)),
            draft,
            reply,
            charset,
        );
        self.traffic
            .fields
            .resume_field(&mut self.traffic.intercept);
    }

    pub(crate) fn inspector_closed(&self) -> bool {
        self.message_layout().1.is_none()
    }

    fn inspector_groups(&self, width: f32) -> View<'_> {
        let t = &self.traffic;
        // A suspended edit can belong to a group hidden since the user left
        // this row. Show the form directly without changing saved preferences.
        if self.intercept_page()
            && let Some(review) = t.fields.review_view()
        {
            return review;
        }
        let p = &self.settings.store.current;
        let width = if self.tab == Tab::Target || self.intercept_page() {
            width - 37.
        } else {
            width
        };
        let mut shown = false;
        let mut groups = column![].width(Fill);
        let live = t.intercept.live().filter(|_| self.intercept_page());
        if let Some(item) = live {
            groups = groups.push(self.live_inspector_status(item)).push(hline());
            shown = true;
        } else if self.intercept_page()
            && let Some(info) = t.intercept.archived_inspector()
        {
            groups = groups.push(info).push(hline());
            shown = true;
        }
        let intercept = self.intercept_page();
        let response = self.intercept_response();
        let repeater = self.tab == Tab::Repeater;
        // A response keeps its associated request visible, as in the legacy editor.
        for &i in &p.order {
            if intercept && i == 6 && !response {
                continue;
            }
            let rows = &t.fields.rows[i];
            let count = if i == 0 {
                let Some(selection) = &t.selection else {
                    continue;
                };
                selection.badge()
            } else {
                let editable = t.fields.editable(i);
                if !p.visible[i] || rows.is_empty() && !editable {
                    continue;
                }
                rows.len().to_string()
            };
            shown = true;
            let badge = label(count).size(12);
            let badge = if repeater {
                container(badge)
                    .padding([1, 9])
                    .style(|theme| container::Style {
                        background: Some(surface(theme, HEAD).into()),
                        border: iced::border::rounded(9),
                        ..Default::default()
                    })
            } else {
                paper(badge, HEAD).padding([1, 6])
            };
            let line = row![
                label(INSPECTOR_WIDGETS[i]).width(Fill),
                badge,
                label(if t.sections[i] { "⌃" } else { "⌄" })
            ]
            .align_y(Center)
            .spacing(6);
            groups = groups
                .push(
                    control(line, M::Traffic(E::Section(i)), BG)
                        .width(Fill)
                        .padding([10, if repeater && width > 260. { 14 } else { 8 }]),
                )
                .push(hline());
            if !t.sections[i] {
                continue;
            }
            if i == 0 {
                if let Some(selection) = &t.selection {
                    groups = groups.push(selection.view(width));
                }
                continue;
            }
            if i == 1 && !t.fields.protocol.is_empty() {
                groups = groups.push(t.fields.protocol_row());
            }
            if rows.is_empty() {
                groups = groups.push(
                    container(label("It's empty in here"))
                        .center_x(Fill)
                        .padding(9),
                );
            } else {
                groups = groups.push(header(&[("Name", 4), ("Value", 6), ("", 1)]));
            }
            for (index, (name, value)) in rows.iter().enumerate() {
                let open = t.fields.detail == Some((i, index));
                let bg = if open {
                    SELECTED
                } else if p.zebra && index % 2 == 1 {
                    BG
                } else {
                    WHITE
                };
                let line: View = if p.inspector_wrap[i] {
                    row![
                        container(label(name))
                            .padding(4)
                            .width(iced::Length::FillPortion(4)),
                        container(label(value))
                            .padding(4)
                            .width(iced::Length::FillPortion(6)),
                        cell(if open { "⌄" } else { "›" }, 1, 22)
                    ]
                    .into()
                } else {
                    row![
                        cell(name, 4, 23),
                        cell(value, 6, 23),
                        cell(if open { "⌄" } else { "›" }, 1, 23)
                    ]
                    .into()
                };
                groups = groups.push(
                    control(line, M::Traffic(E::FieldDetail(i, index)), bg)
                        .padding(0)
                        .width(Fill),
                );
                if open {
                    groups = groups
                        .push(t.fields.field_detail(i, index, width))
                        .push(hline());
                }
            }
            if let Some(footer) = t.fields.footer(i) {
                groups = groups.push(footer);
            }
        }
        if !shown {
            let notice = if t.fields.pending.is_some() || t.fields.queued.is_some() {
                "Loading Inspector fields..."
            } else {
                "Select text in the message to inspect it."
            };
            groups = groups.push(container(label(notice)).padding(10))
        }
        groups.into()
    }

    pub(crate) fn with_inspector<'a>(&'a self, pair: View<'a>) -> View<'a> {
        let (_, inspector) = self.message_layout();
        let short =
            self.height / self.zoom < 680. || self.traffic.layout == message_view::Layout::Stacked;
        let Some(inspector_width) = inspector else {
            return pair;
        };
        let left = self.traffic.inspector_left;
        let mut header = row![title("Inspector"), space().width(Fill)].align_y(Center);
        for (symbol, hint, event, on) in [
            ("◧", "Dock on left", E::DockLeft(true), left),
            ("◨", "Dock on right", E::DockLeft(false), !left),
            ("⇵", "Expand all", E::ExpandAll(true), false),
            ("⇈", "Collapse all", E::ExpandAll(false), false),
            ("×", "Close Inspector", E::Inspector, false),
        ] {
            let icon = label(symbol).size(16).tone(if on { WHITE } else { INK });
            header = header.push(tooltip(
                control(
                    container(icon).center(21),
                    M::Traffic(event),
                    if on { ACCENT } else { CLEAR },
                )
                .padding(0),
                paper(label(hint), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        let groups = self.inspector_groups(inspector_width);
        let inspector = paper(
            column![
                container(header)
                    .padding([
                        0,
                        if self.tab == Tab::Repeater && inspector_width > 260. {
                            14
                        } else {
                            6
                        }
                    ])
                    .center_y(if short { 28 } else { 42 }),
                hline(),
                scrollable(groups).height(Fill)
            ],
            BG,
        )
        .width(Fill)
        .height(Fill);
        let inspector = self.inspector_panel(inspector.into(), inspector_width, short);
        if left {
            row![
                inspector,
                divider(Part::Inspector, inspector_width, false),
                pair
            ]
        } else {
            row![
                pair,
                divider(Part::Inspector, inspector_width, true),
                inspector
            ]
        }
        .height(Fill)
        .into()
    }
}
