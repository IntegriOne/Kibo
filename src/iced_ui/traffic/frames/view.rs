use super::*;
use crate::traffic::highlight;
use crate::{message_view, widgets::*};
use iced::{
    Center, Fill,
    widget::{column, *},
};

impl App {
    pub(crate) fn frame_dialog(&self, kind: Dialog) -> View<'_> {
        self.traffic.frames.dialog(kind)
    }
}

impl State {
    pub(super) fn dialog(&self, kind: Dialog) -> View<'_> {
        let state = self;
        match kind {
            Dialog::Remove{all}=>column![
                label(if all {format!("Delete all {} WebSocket messages in this project, including filtered messages?",state.targets.len())} else {format!("Delete {} selected WebSocket message(s) and their annotations?",state.targets.len())}),
                label("The HTTP exchanges and original import file will be kept."),
                row![space().width(Fill),btn("Cancel",M::Dismiss),primary(if all{"Clear history"}else{"Delete"},send(A::Delete))].spacing(8)
            ].spacing(12).width(394).into(),
            Dialog::Help=>column![
                label("Review WebSocket frames from local history, HAR or legacy V7 archives. Right-click to add notes or highlight a message."),
                label("Length shows measured payload bytes or the UTF-8 size of imported text. When the archive omits a WebSocket ID, the exchange number is shown. Unknown edit status is marked with a dash. Listener port falls back to the parent exchange. Filter by the actual listener port or by the destination URL port."),
                label(crate::platform::shortcut("Ctrl+click selects individual messages. Shift+click selects a range. Right-click a selection to add notes, change highlights or copy URLs.")),
                label("Turning off the filter keeps quick search, project scope and the selected exchange active."),
            ].spacing(12).into(),
            Dialog::Columns=>{
                let mut panel=column![].spacing(8);
                for (name,f,_) in COLUMNS {
                    let visible=!state.hidden.contains(&f);
                    let mut check=checkbox(visible).label(name);
                    if !visible || state.columns().count()>1 {
                        check=check.on_toggle(move |v|send(A::Show(f,v)));
                    }
                    panel=panel.push(check);
                }
                panel.push(btn("Restore defaults",send(A::Restore)))
                    .push(hline()).push(btn("Show new history window",M::OpenFrameWindow)).into()
            }
            Dialog::Note(key)=>column![
                (state.targets.len()>1).then(||label(format!("{} messages selected. Only the fields you change will be applied to all of them.",state.targets.len()))),
                bold("Notes"),
                field("Add notes",&state.note.notes,|s|send(A::Note(s))).on_submit(send(A::Save(key))),
                bold("Highlight"),
                highlight::frame_palette(state.note.highlight()),
                row![space().width(Fill),btn("Cancel",M::Dismiss),primary("Save",send(A::Save(key)))].spacing(8)
            ].spacing(12).into(),
            Dialog::Filter=>{
                let d=&state.draft;
                let check=|name:&'static str,get:fn(&mut Filter)->&mut bool|{
                    let mut draft=d.clone();
                    let value=*get(&mut draft);
                    checkbox(value).label(name).text_size(13).size(15).on_toggle(move|v|{
                        let mut next=draft.clone();
                        *get(&mut next)=v;
                        send(A::Draft(next))
                    })
                };
                let requests=column![
                    bold("Filter by request type"),
                    check("Show only in-scope items",|f|&mut f.scope),
                    check("Hide outgoing messages",|f|&mut f.hide_out),
                    check("Hide incoming messages",|f|&mut f.hide_in),
                    pick_list((0..=16).map(opcode).collect::<Vec<_>>(),Some(opcode(d.opcode.unwrap_or(16))),move |s|{
                        let value=s.split_whitespace().next().and_then(|n|n.parse().ok());
                        send(A::Draft(Filter{opcode:value,..d.clone()}))
                    }).text_size(13)
                ].spacing(10).width(Fill);
                let search=column![
                    bold("Filter by search term"),
                    field("Message or URL",&d.term,move |term|send(A::Draft(Filter{term,..d.clone()}))).on_submit(send(A::Apply(true))),
                    check("Regex",|f|&mut f.regex),check("Case sensitive",|f|&mut f.case),
                    check("Negative search",|f|&mut f.negative)
                ].spacing(10).width(Fill);
                let notes=column![
                    bold("Filter by annotation"),
                    check("Show only items with notes",|f|&mut f.notes),
                    check("Show only highlighted items",|f|&mut f.highlighted),
                    bold("Filter by listener"),
                    field("Listener port",&d.listener_port,move |listener_port|send(A::Draft(Filter{listener_port,..d.clone()}))).on_submit(send(A::Apply(true))),
                    bold("Destination port"),
                    field("Any port",&d.port,move |port|send(A::Draft(Filter{port,..d.clone()}))).on_submit(send(A::Apply(true)))
                ].spacing(10).width(Fill);
                let mut form=column![row![requests,search,notes].spacing(15)].spacing(15);
                if let Some(error)=state.error {form=form.push(label(error).tone(SEVERITIES[0]));}
                form.push(hline()).push(row![
                    btn("Show all",send(A::Draft(Filter::default()))),
                    btn("Revert changes",send(A::Revert)),space().width(Fill),
                    btn("Cancel",M::Dismiss),btn("Apply",send(A::Apply(false))),
                    primary("Apply & close",send(A::Apply(true)))
                ].spacing(6)).into()
            }
        }
    }

    pub(super) fn visible(
        &self,
        current: Option<FrameIndex>,
        visible: &[FrameIndex],
    ) -> Option<FrameIndex> {
        if self.anchor.is_some() && self.marked.is_empty() {
            return None;
        }
        current
            .filter(|key| visible.contains(key))
            .or_else(|| visible.first().copied())
    }
}

impl App {
    pub(super) fn visible_frame(&self, visible: &[FrameIndex]) -> Option<FrameIndex> {
        self.traffic.frames.visible(self.traffic.frame, visible)
    }

    pub(crate) fn frame_shortcut(&self, action: impl FnOnce(FrameIndex) -> E) -> M {
        self.visible_frame(&self.frame_keys())
            .map_or(M::Ignore, |key| M::Traffic(action(key)))
    }
    pub(in crate::traffic) fn frame_history(&self) -> View<'_> {
        self.frame_panel(None)
    }

    pub(super) fn frame_panel<'a>(&'a self, detached: Option<&'a FrameWindow>) -> View<'a> {
        let t = &self.traffic;
        let (s, search, exchange, scoped, scroll_y, current, pane, size) = match detached {
            Some(w) => (
                &w.state, &w.search, w.exchange, false, w.scroll_y, w.frame, &w.pane, w.size,
            ),
            None => (
                &t.frames,
                &self.search,
                t.frame_exchange,
                t.scope_only,
                t.frame_scroll,
                t.frame,
                &self.panes[0],
                iced::Size::new(self.width, self.height),
            ),
        };
        let available = size.width / self.zoom;
        if self
            .project
            .entries
            .iter()
            .all(|entry| entry.frames.is_empty())
        {
            let actions = row![
                link("Learn more", send(A::Open(Dialog::Help))),
                primary("Open browser", M::Toggle(Popup::Browser))
            ]
            .align_y(Center)
            .spacing(14);
            let card = column![
                canvas(HistoryArt).width(138).height(74),
                space().height(12),
                bold("WebSockets history is empty").size(20),
                label("WebSocket messages sent through the proxy will appear here.")
                    .width(325)
                    .center(),
                actions
            ]
            .spacing(15)
            .align_x(Center);
            return paper(container(card).center(Fill), BG)
                .width(Fill)
                .height(Fill)
                .into();
        }
        let rows = s.rows_cached(&self.project, search, exchange, scoped);
        let keys: Vec<_> = rows.iter().map(|&(_, key)| key).collect();
        let selection = s.visible(current, &keys);
        let summary = s.summary(
            rows.len(),
            scoped,
            exchange.is_some(),
            !search.trim().is_empty(),
        );
        let mut bar = row![
            logger::filter_button(
                format!("Filter settings: {summary}"),
                send(A::Open(Dialog::Filter))
            ),
            field("Search", search, M::Search).width((available * 0.23).clamp(120., 280.)),
            toggler(!s.off)
                .label(if s.off { "Filter off" } else { "Filter on" })
                .text_size(13)
                .size(16)
                .style(themed_toggler_style)
                .on_toggle(|v| send(A::Enabled(v))),
            control(
                glyph("\u{e897}", "?", 17.),
                send(A::Open(Dialog::Help)),
                CLEAR
            )
            .padding(3),
            control(
                glyph("\u{e712}", "⋮", 16.),
                send(A::Open(Dialog::Columns)),
                CLEAR
            )
            .padding(3)
        ]
        .spacing(10)
        .align_y(Center);
        if s.marked.len() > 1 {
            bar = bar.push(
                label(format!(
                    "{} selected",
                    keys.iter().filter(|k| s.marked.contains(k)).count()
                ))
                .tone(ACCENT),
            );
        }
        if exchange.is_some() {
            bar = bar.push(link("All exchanges", M::Traffic(E::FrameExchange(None))));
        }
        let cols = s.column_widths(available);
        let custom = !s.widths.is_empty();
        let width = s.total_width(available);
        let mut heading = row![];
        for &(name, f, w, px) in &cols {
            let col_w = if custom {
                iced::Length::Fixed(px)
            } else {
                iced::Length::FillPortion(w)
            };
            heading = heading
                .push(crate::traffic::table::sort_header(
                    name,
                    col_w,
                    (s.order == f).then_some(!s.descending),
                    send(A::Sort(f)),
                ))
                .push(split::column_divider(px, move |v| {
                    send(A::ResizeColumn(f, v))
                }));
        }
        let height = match detached {
            Some(w) => w
                .row_height
                .unwrap_or(size.height / self.zoom * 0.38 - 26.)
                .clamp(58., (size.height / self.zoom - 295.).max(58.)),
            None => self.rows_height(false),
        };
        let wide = width > available;
        let list_height = if wide { height - 10. } else { height };
        let window = super::super::row_window(rows.len(), scroll_y, list_height, 21.);
        let mut list = column![].width(Fill);
        if window.start > 0 {
            list = list.push(space().height(window.start as f32 * 21.));
        }
        for n in window.clone() {
            let (number, key @ (i, j)) = rows[n];
            let e = &self.project.entries[i];
            let f = &e.frames[j];
            let mark = self
                .project
                .frame_review(key)
                .and_then(FrameReview::highlight);
            let mut line = row![];
            for &(_, field, w, px) in &cols {
                let col_w = if custom {
                    iced::Length::Fixed(px)
                } else {
                    iced::Length::FillPortion(w)
                };
                let text = match field {
                    F::Number => (number + 1).to_string(),
                    F::Url => e.url.to_string(),
                    F::Direction => match Direction::from_capture(&f.direction) {
                        Direction::Outgoing => "→  To server".into(),
                        Direction::Incoming => "←  To client".into(),
                        Direction::Other => f.direction.clone(),
                    },
                    F::Edited => match f.edited {
                        Some(true) => "✓",
                        Some(false) => "",
                        None => "—",
                    }
                    .into(),
                    F::Listener => listener_port(e, f)
                        .map(|port| port.to_string())
                        .unwrap_or_default(),
                    F::Length => f.payload_len().to_string(),
                    F::Notes => notes(&self.project, key).to_owned(),
                    F::Tls => if tls(e) { "✓" } else { "" }.to_string(),
                    F::Time => f.time.map_or_else(String::new, format_time),
                    F::Id => connection_id(f, i).to_string(),
                };
                line = line
                    .push(cell(text, 1, 21).width(col_w))
                    .push(space().width(split::COL_GAP));
            }
            let item = highlight::history_row(
                line,
                M::Traffic(E::Frame(i, j)),
                mark,
                selection == Some(key) || s.marked.contains(&key),
                self.settings.store.current.zebra && n % 2 == 1,
            );
            list = list.push(mouse_area(item).on_right_press(M::Traffic(E::FrameMenu(key))));
        }
        if rows.is_empty() {
            list = list.push(
                container(
                    row![
                        label("No matching messages"),
                        link("Reset filters", send(A::Reset)),
                        t.scope_only
                            .then(|| link("Show all scopes", M::Traffic(E::Scope(false)))),
                    ]
                    .spacing(14)
                    .align_y(Center),
                )
                .padding(12),
            );
        }
        if window.end < rows.len() {
            list = list.push(space().height((rows.len() - window.end) as f32 * 21.));
        }
        let id = detached.map_or_else(
            || Id::new("proxy-websocket-history"),
            |w| w.scroll_id.clone(),
        );
        let frame_scroll = scrollable(list)
            .id(id)
            .height(list_height)
            .on_scroll(|v| M::Traffic(E::FrameScroll(v.absolute_offset().y)));
        let table = column![paper(heading.height(26), HEAD).width(Fill), frame_scroll];
        let table: View = if wide {
            scrollable(table.width(width))
                .width(Fill)
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new().spacing(0),
                ))
                .into()
        } else {
            table.into()
        };
        let mut panel = column![
            paper(bar, BG).padding(10).width(Fill),
            table,
            split::divider(split::Part::Rows, height, false)
        ]
        .height(Fill);
        if let Some(key @ (i, j)) = selection {
            let entry = &self.project.entries[i];
            let frame = &entry.frames[j];
            let review = notes(&self.project, key);
            let mut tools = row![
                bold(format!(
                    "{} · {} · {} bytes",
                    direction(&frame.direction),
                    opcode(frame.opcode),
                    frame.payload_len()
                )),
                container(label(review).wrapping(text::Wrapping::None))
                    .clip(true)
                    .width(Fill),
                link(
                    if s.details {
                        "Hide inspector"
                    } else {
                        "Inspector"
                    },
                    send(A::Details)
                ),
                link("Notes", frame_note(key)),
            ]
            .spacing(12)
            .align_y(Center);
            if frame.has_payload() && available > 680. {
                let selected = if s.marked.contains(&key) {
                    keys.iter()
                        .copied()
                        .filter(|k| s.marked.contains(k))
                        .collect()
                } else {
                    vec![key]
                };
                tools = tools.push(link(
                    "Review in Intercept",
                    M::Traffic(E::Intercept(
                        crate::traffic::intercept::Action::ReviewFrames(selected),
                    )),
                ));
            }
            if !frame.has_payload() && available > 850. {
                tools = tools.push(link("Open exchange", M::Traffic(E::Open(i))));
            }
            panel = panel.push(paper(tools, BG).width(Fill).padding([5, 10]));
            let mut lower = row![].height(Fill);
            if frame.has_payload() {
                let width = if s.details {
                    available - 274.
                } else {
                    available
                };
                lower = lower.push(
                    container(pane.view(
                        false,
                        width.max(200.),
                        message_view::Layout::Columns,
                        false,
                        size.height / self.zoom < 680.,
                    ))
                    .width(Fill),
                );
            } else {
                lower = lower.push(
                    container(label(
                        "The local listener recorded metadata only. No payload was saved.",
                    ))
                    .padding(14)
                    .width(Fill),
                );
            }
            if s.details {
                let info = column![
                    bold("Message attributes"),
                    label(entry.url.as_str()),
                    label(format!("WebSocket ID  {}", connection_id(frame, i))),
                    label(format!(
                        "Listener port  {}",
                        frame
                            .history_port(entry)
                            .map_or_else(|| "—".into(), |p| p.to_string())
                    )),
                    label(format!("TLS  {}", if tls(entry) { "Yes" } else { "No" })),
                    label(format!(
                        "Time  {}",
                        frame.time.map_or_else(|| "—".into(), format_time)
                    )),
                    label(format!(
                        "Edited  {}",
                        match frame.edited {
                            Some(true) => "Yes",
                            Some(false) => "No",
                            None => "—",
                        }
                    )),
                    bold("Notes"),
                    label(review),
                    link("Open exchange", M::Traffic(E::Open(i)))
                ]
                .spacing(8)
                .padding(10);
                lower = lower
                    .push(vline())
                    .push(scrollable(info).width(273).height(Fill));
            }
            panel = panel.push(lower);
        }
        panel.into()
    }
}

pub(in crate::traffic) fn opcode(code: u8) -> String {
    let name = match code {
        0 => "Continuation",
        1 => "Text",
        2 => "Binary",
        8 => "Close",
        9 => "Ping",
        10 => "Pong",
        16 => return "Text and binary messages".to_owned(),
        _ => "Other",
    };
    format!("{code} · {name}")
}
pub(in crate::traffic) fn format_time(seconds: f64) -> String {
    chrono::DateTime::from_timestamp_millis((seconds * 1000.) as i64)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%H:%M:%S %-d %b %Y")
                .to_string()
        })
        .unwrap_or_default()
}

// Same stacked paper illustration as the legacy history empty state.
struct HistoryArt;
impl canvas::Program<M> for HistoryArt {
    type State = ();
    fn draw(
        &self,
        _: &(),
        renderer: &iced::Renderer,
        theme: &iced::Theme,
        bounds: iced::Rectangle,
        _: iced::mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let point = |x: f32, y: f32, dy: f32| {
            iced::Point::new(69. + (x - y) * 0.65, 34. + (x + y) * 0.29 + dy)
        };
        let accent = theme.palette().primary;
        for (w, h, dy, color) in [
            (44., 58., 9., iced::Color::from_rgba(0., 0., 0., 0.10)),
            (44., 58., 4., surface(theme, LINE)),
            (44., 58., 0., accent),
            (37., 51., 0., surface(theme, SELECTED)),
        ] {
            let sheet = canvas::Path::new(|b| {
                b.move_to(point(-w, -h, dy));
                for (x, y) in [(w, -h), (w, h), (-w, h)] {
                    b.line_to(point(x, y, dy));
                }
                b.close();
            });
            frame.fill(&sheet, color);
        }
        for n in 0..4 {
            let y = -34. + 20. * n as f32;
            let line = canvas::Path::line(
                point(-26., y, 0.),
                point(if n % 2 == 0 { 20. } else { 6. }, y, 0.),
            );
            frame.stroke(
                &line,
                canvas::Stroke::default().with_width(2.).with_color(accent),
            );
        }
        vec![frame.into_geometry()]
    }
}
