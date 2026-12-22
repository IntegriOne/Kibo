use super::strip::{Close, Command as C, Dialog as D, HISTORY, send};
use super::*;
use iced::{Color, Padding, mouse, widget::column};

const HISTORY_ROW: f32 = 30.;
const HISTORY_LIST: &str = "repeater-history-list";
const HISTORY_BAR: f32 = 28.;
const HISTORY_CHROME: f32 = 2. * HISTORY_BAR + 2.; // Two separators.
const MENU_PADDING: f32 = 12.; // Applied by the shell on each side.

fn history_bounds(
    button: iced::Rectangle,
    viewport: iced::Size,
    entries: usize,
) -> iced::Rectangle {
    const EDGE: f32 = 8.;
    const GAP: f32 = 5.;
    let width = (viewport.width - 2. * EDGE).clamp(1., 310. + 2. * MENU_PADDING);
    let desired = HISTORY_CHROME + 2. * MENU_PADDING + HISTORY_ROW * entries.clamp(1, 7) as f32;
    let below = button.y + button.height + GAP;
    let room_below = viewport.height - EDGE - below;
    let room_above = button.y - GAP - EDGE;
    let down = room_below >= desired || room_below >= room_above;
    let height = desired.min(room_below.max(room_above).max(1.));
    let y = if down { below } else { button.y - GAP - height };
    iced::Rectangle {
        x: button
            .x
            .clamp(EDGE, (viewport.width - EDGE - width).max(EDGE)),
        y: y.clamp(EDGE, (viewport.height - EDGE - height).max(EDGE)),
        width,
        height,
    }
}

pub(super) const COLORS: [u32; 15] = [
    0xddddfb, 0xfbd9d9, 0xfbe2cc, 0xd2eed2, 0xdbe7fb, 0xcdf1f6, 0xf8d8f2, 0xb9b9b9, 0x8e8eee,
    0xe66278, 0xe69e48, 0x5db65d, 0x6a8dce, 0x5dc4d4, 0xd66898,
];

fn swatch(i: usize) -> Color {
    let [_, r, g, b] = COLORS[i % COLORS.len()].to_be_bytes();
    Color::from_rgb8(r, g, b)
}

fn group_colors(index: usize) -> (Color, Color, Color) {
    let fill = swatch(index);
    let line = Color::from_rgb(fill.r * 0.89, fill.g * 0.89, fill.b * 0.89);
    let ink = if 0.299 * fill.r + 0.587 * fill.g + 0.114 * fill.b > 150. / 255. {
        Color::from_rgb8(26, 26, 26)
    } else {
        Color::WHITE
    };
    (fill, line, ink)
}

fn short(text: &str) -> String {
    if text.chars().count() > 16 {
        format!("{}…", text.chars().take(15).collect::<String>())
    } else {
        text.into()
    }
}

fn hint<'a>(item: impl Into<View<'a>>, caption: impl text::IntoFragment<'a>) -> View<'a> {
    tooltip(
        item,
        paper(label(caption), HEAD).padding(5),
        tooltip::Position::Bottom,
    )
    .delay(iced::time::Duration::from_millis(500))
    .into()
}

impl App {
    fn draft_pill(&self, i: usize) -> View<'_> {
        let active = i == self.draft;
        let editing = active && self.popup == Some(Popup::Draft(D::Rename));
        let group = self.group(i);
        let last = group.is_none() || self.group(i + 1) != group;
        let colors = group.map(|g| group_colors(g.color));
        let name = self.tab_name(i);
        let caption = if editing {
            self.drafts.strip.text.clone()
        } else {
            short(&name)
        };
        let width = tab_width(&caption);
        let height = if group.is_some() { 2. } else { 3. };
        let label_area: View = if editing {
            tab_title(
                &self.drafts.strip.text,
                |text| send(C::SetText(text)),
                colors.map(|(_, _, ink)| ink),
            )
        } else {
            let mut title = label(caption).wrapping(text::Wrapping::None);
            if let Some((_, _, ink)) = colors {
                title = title.color(ink);
            }
            let text = container(title)
                .clip(true)
                .width(Fill)
                .align_x(if active {
                    iced::Left
                } else {
                    iced::alignment::Horizontal::Center
                })
                .padding([0, 6])
                .center_y(26. - height);
            mouse_area(text)
                .on_press(M::Draft(i))
                .on_right_press(send(C::Show(D::Menu(i))))
                .on_double_click(send(C::Show(D::Rename)))
                .interaction(mouse::Interaction::Pointer)
                .into()
        };
        let mut head = row![label_area]
            .align_y(Center)
            .width(width)
            .height(26. - height);
        if active {
            let mut icon = glyph("\u{e711}", "×", 12.);
            if let Some((_, _, ink)) = colors {
                icon = icon.color(ink);
            }
            if self.closing(Close::Current, i).next().is_some() {
                head =
                    head.push(control(icon, M::DraftAction(Event::Close), CLEAR).padding([4, 4]));
            } else {
                head = head.push(container(icon.color(Color::from_rgb8(147, 147, 147))).padding(4));
            }
        }
        let foot = bar(if active { ACCENT } else { CLEAR }, width, height);
        let pill = container(column![head, foot])
            .width(width)
            .style(move |theme: &iced::Theme| {
                let (fill, border) = if let Some((bg, line, _)) = colors {
                    (
                        bg,
                        iced::border::rounded(iced::border::right(if last { 4. } else { 0. }))
                            .width(1)
                            .color(line),
                    )
                } else {
                    (
                        surface(theme, if active { WHITE } else { HEAD }),
                        iced::border::rounded(5),
                    )
                };
                container::Style {
                    background: Some(fill.into()),
                    border,
                    ..Default::default()
                }
            });
        let tab = container(pill).padding(Padding::ZERO.right(if last { 6. } else { 0. }));
        if editing { tab.into() } else { hint(tab, name) }
    }

    fn history_menu_bounds(&self) -> iced::Rectangle {
        history_bounds(
            self.drafts.strip.history_anchor,
            iced::Size::new(self.width / self.zoom, self.height / self.zoom),
            self.active_http_runtime().map_or(0, |rt| rt.history.len()),
        )
    }

    pub(super) fn scroll_to_history_selection(&self) -> Task<M> {
        let Some(rt) = self.active_http_runtime() else {
            return Task::none();
        };
        let Some(pos) = rt.history_pos else {
            return Task::none();
        };
        let visible = self.history_menu_bounds().height - 2. * MENU_PADDING - HISTORY_CHROME;
        // The newest entry is at the top. Keep the active row near the middle.
        let row = rt.history.len().saturating_sub(pos + 1);
        let y = (row as f32 * HISTORY_ROW - (visible - HISTORY_ROW) / 2.).max(0.);
        operation::scroll_to(HISTORY_LIST, operation::AbsoluteOffset { x: 0., y })
    }

    pub(crate) fn tab_menu_position(&self, dialog: D) -> Option<(f32, f32)> {
        if dialog == D::HistoryMenu {
            let bounds = self.history_menu_bounds();
            return Some((bounds.x, bounds.y));
        }
        if !matches!(
            dialog,
            D::Menu(_) | D::GroupMenu(_) | D::Plus | D::Join | D::SendMenu | D::HttpVersion
        ) {
            return None;
        }
        let height = match dialog {
            D::Menu(i) => {
                let base = if self.group(i).is_some() { 340. } else { 304. };
                if self.socket_tab_at(i) {
                    base + 28.
                } else {
                    base
                }
            }
            D::Plus => 270.,
            D::GroupMenu(_) => 252.,
            D::SendMenu => 240.,
            D::HttpVersion => 156.,
            _ => 332.,
        };
        let point = self.drafts.pointer;
        let y = if self.drafts.strip.bottom {
            self.workspace_height() - 87. - height
        } else {
            73. + point.y
        };
        Some((
            point.x.clamp(12., (self.width / self.zoom - 340.).max(12.)),
            y.clamp(36., (self.height / self.zoom - height).max(36.)),
        ))
    }

    fn group_pill(&self, i: usize, g: &DraftGroup) -> View<'static> {
        let (fill, line, ink) = group_colors(g.color);
        let count = (i..self.project.drafts.len())
            .take_while(|&k| self.group(k) == Some(g))
            .count();
        let badge = container(bold(count.to_string()).color(ink))
            .center_x(30)
            .center_y(18)
            .style(move |_| container::Style {
                background: Some(line.into()),
                border: iced::border::rounded(9),
                ..Default::default()
            });
        let folder = column![bar(line, 6, 3), bar(line, 14, 9)];
        let toggle = send(C::Toggle(i));
        let name = mouse_area(
            container(
                row![folder, label(short(&g.name)).color(ink), badge]
                    .spacing(9)
                    .align_y(Center),
            )
            .center_y(26)
            .padding(Padding::ZERO.left(8)),
        )
        .on_press(if g.collapsed {
            toggle.clone()
        } else {
            M::Draft(i)
        })
        .interaction(mouse::Interaction::Pointer);
        let chevron = mouse_area(
            container(
                glyph(
                    if g.collapsed { "\u{e76c}" } else { "\u{e70d}" },
                    if g.collapsed { "›" } else { "⌄" },
                    12.,
                )
                .color(ink),
            )
            .center(26),
        )
        .on_press(toggle)
        .interaction(mouse::Interaction::Pointer);
        let radius = if g.collapsed {
            iced::border::radius(4)
        } else {
            iced::border::left(4)
        };
        let block = container(row![name, chevron]).style(move |_| container::Style {
            background: Some(fill.into()),
            border: iced::border::rounded(radius).width(1).color(line),
            ..Default::default()
        });
        let block = mouse_area(block).on_right_press(send(C::Show(D::GroupMenu(i))));
        hint(
            container(block).padding(Padding::ZERO.right(if g.collapsed { 6. } else { 0. })),
            format!("Tab group: {}", g.name),
        )
    }

    pub(crate) fn scroll_to_draft(&self) -> Task<M> {
        let count = self.project.drafts.len();
        let offset = if count < 2 {
            0.
        } else {
            self.draft as f32 / (count - 1) as f32
        };
        let id = if self.drafts.strip.wrap {
            "draft-tabs-y"
        } else {
            "draft-tabs-x"
        };
        operation::snap_to(
            id,
            operation::RelativeOffset {
                x: offset,
                y: offset,
            },
        )
    }

    pub(super) fn tab_strip(&self) -> View<'_> {
        let count = self.project.drafts.len();
        let mut tabs = row![].align_y(Center);
        if count == 0 {
            tabs = tabs.push(
                control(
                    container(label(
                        self.project.draft_counter.saturating_add(1).to_string(),
                    ))
                    .center_x(44)
                    .center_y(30),
                    M::NewDraft(String::new()),
                    WHITE,
                )
                .padding(0),
            );
        }
        for i in 0..count {
            if let Some(g) = self.group(i) {
                if i == 0 || self.group(i - 1) != Some(g) {
                    tabs = tabs.push(self.group_pill(i, g));
                }
                if g.collapsed {
                    continue;
                }
            }
            tabs = tabs.push(self.draft_pill(i));
        }
        tabs = tabs.push(hint(
            control(glyph("\u{e710}", "+", 16.), send(C::Show(D::Plus)), CLEAR),
            "New tab",
        ));
        let list: View = if self.drafts.strip.wrap {
            container(scrollable(tabs.width(Fill).wrap()).id("draft-tabs-y"))
                .max_height(104)
                .width(Fill)
                .into()
        } else {
            scrollable(tabs)
                .id("draft-tabs-x")
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new().width(4).scroller_width(4),
                ))
                .height(34)
                .width(Fill)
                .into()
        };
        let bottom = self.drafts.strip.bottom;
        let mut strip = row![list].align_y(Center).spacing(4);
        if count > 1 {
            strip = strip
                .push(hint(
                    control(label("‹").size(18), self.draft_step(false), CLEAR).padding([2, 6]),
                    "Previous tab",
                ))
                .push(hint(
                    control(label("›").size(18), self.draft_step(true), CLEAR).padding([2, 6]),
                    "Next tab",
                ));
        }
        strip = strip
            .push(hint(
                control(glyph("\u{e721}", "⌕", 16.), send(C::Show(D::Search)), CLEAR).padding(5),
                "Search tabs",
            ))
            .push(hint(
                control(
                    glyph(if bottom { "\u{e70d}" } else { "\u{e70e}" }, "⌃", 14.),
                    send(C::Bottom),
                    CLEAR,
                )
                .padding(5),
                "Move the tab strip",
            ))
            .push(hint(
                control(glyph("\u{e712}", "⋮", 16.), send(C::Show(D::Plus)), CLEAR).padding(5),
                "Tab options",
            ));
        mouse_area(strip.padding(Padding::from([6, 12])).width(Fill))
            .on_move(M::DraftPointer)
            .into()
    }

    pub(crate) fn draft_dialog(&self, dialog: D) -> View<'_> {
        let state = &self.drafts.strip;
        let count = self.project.drafts.len();
        let menu_item = |name: &'static str, message: M, enabled: bool| -> View<'_> {
            let key = crate::hotkey_actions::ACTIONS
                .iter()
                .find(|a| a.name == name)
                .map_or("", |a| self.settings.store.current.hotkeys.get(a));
            let content = row![label(name), space().width(Fill), label(key).size(12)]
                .spacing(4)
                .align_y(Center);
            if enabled {
                control(content, message, CLEAR)
                    .padding([5, 9])
                    .width(Fill)
                    .into()
            } else {
                container(content)
                    .style(|_| container::Style::default().color(Color::from_rgb8(145, 145, 145)))
                    .padding([5, 9])
                    .width(Fill)
                    .into()
            }
        };
        let reopen = || {
            menu_item(
                "Reopen closed tab",
                M::DraftAction(Event::Reopen),
                !self.drafts.closed.is_empty(),
            )
        };
        let close = |label, kind, i| {
            menu_item(
                label,
                send(C::Close(kind, i)),
                self.closing(kind, i).next().is_some(),
            )
        };
        let name = || field("", &state.text, |text| send(C::SetText(text))).id("draft-name");
        match dialog {
            D::Plus => column![
                menu_item("New HTTP tab", M::NewDraft(String::new()), true),
                menu_item("New WebSocket tab", send(C::NewSocket), true),
                menu_item("New tab group", send(C::NewGroup(false)), count > 0),
                hline(),
                menu_item(
                    "Send all tabs in sequence (separate connections)",
                    M::DraftAction(Event::SendAll { parallel: false }),
                    count > 0
                ),
                menu_item(
                    "Send all tabs in parallel",
                    M::DraftAction(Event::SendAll { parallel: true }),
                    count > 0
                ),
                hline(),
                close("Close all tabs", Close::All, 0),
                hline(),
                reopen(),
                hline(),
                menu_item(
                    if state.wrap {
                        "Scrolling view"
                    } else {
                        "Wrapped view"
                    },
                    send(C::Wrap(!state.wrap)),
                    true
                )
            ]
            .width(310)
            .into(),
            D::Menu(i) => column![
                menu_item("Rename tab", send(C::Show(D::Rename)), true),
                menu_item("Duplicate tab", M::DraftAction(Event::Duplicate), true),
                menu_item("Move tab left", M::DraftAction(Event::Move(false)), i > 0),
                menu_item(
                    "Move tab right",
                    M::DraftAction(Event::Move(true)),
                    i + 1 < count
                ),
                hline(),
                close("Close tab", Close::Current, i),
                close("Close other tabs", Close::Others, i),
            ]
            .extend(
                self.group(i)
                    .is_some()
                    .then(|| close("Close other tabs in group", Close::OthersInGroup, i)),
            )
            .push(close("Close tabs to the left", Close::Left, i))
            .push(close("Close tabs to the right", Close::Right, i))
            .push(reopen())
            .push(hline())
            .push(menu_item(
                "Add tab to group    ›",
                send(C::Show(D::Join)),
                true,
            ))
            .extend(
                self.group(i)
                    .map(|_| menu_item("Remove from tab group", send(C::Join(None)), true)),
            )
            .width(276)
            .into(),
            D::Join => {
                let mut list = column![
                    menu_item("New tab group", send(C::NewGroup(true)), true),
                    hline()
                ];
                for (i, g) in self.group_heads() {
                    let selected = self.group(self.draft) == Some(g);
                    list = list.push(
                        control(
                            row![
                                bar(swatch(g.color), 14, 14),
                                label(&g.name),
                                space().width(Fill),
                                label(if selected { "✓" } else { "" })
                            ]
                            .align_y(Center)
                            .spacing(8),
                            if selected {
                                M::Dismiss
                            } else {
                                send(C::Join(Some(i)))
                            },
                            CLEAR,
                        )
                        .width(Fill),
                    );
                }
                container(scrollable(list))
                    .max_height(305)
                    .width(225)
                    .into()
            }
            D::GroupMenu(i) => {
                use kibo::repeater::settings::SendMode;
                let mode = self.tab_http_mode(i);
                column![
                    menu_item(
                        if self.group(i).is_some_and(|g| g.collapsed) {
                            "Expand group"
                        } else {
                            "Collapse group"
                        },
                        send(C::Toggle(i)),
                        true
                    ),
                    menu_item("Edit group", send(C::EditGroup(i)), true),
                    hline(),
                    menu_item(
                        "Send group in sequence (single connection)",
                        M::DraftAction(Event::SendGroupNow(i, SendMode::SequenceSingle)),
                        true
                    ),
                    menu_item(
                        "Send group in sequence (separate connections)",
                        M::DraftAction(Event::SendGroupNow(i, SendMode::SequenceSeparate)),
                        true
                    ),
                    control(
                        label(SendMode::Parallel.menu_label(mode)),
                        M::DraftAction(Event::SendGroupNow(i, SendMode::Parallel)),
                        CLEAR,
                    )
                    .padding([5, 9])
                    .width(Fill),
                    hline(),
                    menu_item("Ungroup tabs", send(C::Ungroup(i)), true),
                    close("Close group", Close::Group, i)
                ]
                .width(318)
                .into()
            }
            D::Rename => unreachable!("tab names are edited inline"),
            D::Search => {
                let mut results = column![].spacing(2);
                let ids = self.find_tabs();
                if ids.is_empty() {
                    results = results.push(label("No matching tabs"));
                }
                for (index, i) in ids.into_iter().enumerate() {
                    results = results.push(
                        control(
                            row![
                                label((i + 1).to_string()).width(44),
                                label(self.tab_name(i)).wrapping(text::Wrapping::None),
                                space().width(Fill),
                                label(self.group(i).map_or("", |g| g.name.as_str()))
                                    .size(12)
                                    .wrapping(text::Wrapping::None)
                            ],
                            M::Draft(i),
                            if state.search_index == index {
                                SELECTED
                            } else {
                                CLEAR
                            },
                        )
                        .width(Fill),
                    );
                }
                column![
                    title("Search tabs"),
                    label("Tab name or number:"),
                    name().on_submit(send(C::Search)),
                    scrollable(results).id("tab-results").height(202),
                    row![
                        space().width(Fill),
                        btn("Cancel", M::Dismiss),
                        primary("OK", send(C::Search))
                    ]
                    .spacing(7)
                ]
                .spacing(9)
                .width(360)
                .into()
            }
            D::SocketTarget => {
                use super::websocket::WsAction;
                column![
                    title("New WebSocket"),
                    label("WebSocket URL (ws:// or wss://):"),
                    field("wss://", &state.text, |s| send(C::SetText(s)))
                        .id("repeater-socket-url")
                        .on_submit(send(C::SaveSocketTarget)),
                    label("Subprotocols (Sec-WebSocket-Protocol, optional):"),
                    field("chat, superchat", &state.ws_subprotocols, |s| {
                        M::DraftAction(Event::Ws(WsAction::SubprotocolsInput(s)))
                    }),
                    label("Extra handshake headers (Name: Value, one per line, optional):"),
                    field("Authorization: Bearer …", &state.ws_headers, |s| {
                        M::DraftAction(Event::Ws(WsAction::HeadersInput(s)))
                    }),
                    label(&state.error).tone(ACCENT),
                    row![
                        btn(
                            "Select existing…",
                            M::DraftAction(Event::Ws(WsAction::OpenSelectDialog))
                        ),
                        space().width(Fill),
                        btn("Save", send(C::SaveSocketTarget)),
                        primary(
                            "Save & Connect",
                            M::DraftAction(Event::Ws(WsAction::SaveAndConnectSocketTarget))
                        ),
                        btn("Cancel", M::Dismiss)
                    ]
                    .spacing(8),
                ]
                .width(460)
                .spacing(8)
                .into()
            }
            D::SelectSocket => self.select_socket_dialog(),
            D::TabSettings => self.tab_settings_dialog(),
            D::HttpVersion => self.http_version_dialog(),
            D::SendMenu => self.send_mode_dialog(),
            D::HistoryMenu => self.history_menu_dialog(),
            D::Target => column![
                title("Configure target details"),
                label("Host:"),
                field("", &state.text, |s| send(C::SetText(s)))
                    .id("repeater-target-host")
                    .on_submit(send(C::SaveTarget)),
                label("Port:"),
                field("", &state.target_port, |s| send(C::TargetPort(s)))
                    .on_submit(send(C::SaveTarget)),
                checkbox(state.target_https)
                    .label("Use HTTPS")
                    .on_toggle(|on| send(C::TargetHttps(on))),
                checkbox(state.target_override_sni)
                    .label("Override SNI (use Host header)")
                    .on_toggle(|on| send(C::TargetOverrideSni(on))),
                label(&state.error).tone(ACCENT),
                row![
                    space().width(Fill),
                    primary("OK", send(C::SaveTarget)),
                    btn("Cancel", M::Dismiss)
                ]
                .spacing(8),
            ]
            .width(340)
            .spacing(9)
            .into(),
            D::Form => self.group_dialog(),
            D::Confirm(kind, i) => {
                let closing = self.closing(kind, i).count();
                let evicted = self.history_evicted_count(kind, i);
                let message = if evicted > 0 {
                    format!(
                        "Closing {closing} tab{}. Only the last {HISTORY} closed tabs can be reopened, so {evicted} older closed tab{} will be dropped from history.",
                        if closing == 1 { "" } else { "s" },
                        if evicted == 1 { "" } else { "s" },
                    )
                } else {
                    format!(
                        "Closing {closing} tab{}. Only the last {HISTORY} can be reopened.",
                        if closing == 1 { "" } else { "s" },
                    )
                };
                column![
                    title("Close tabs?"),
                    label(message),
                    row![
                        space().width(Fill),
                        btn("Cancel", M::Dismiss),
                        primary("Close tabs", send(C::Confirm))
                    ]
                    .spacing(8)
                ]
                .width(370)
                .spacing(14)
                .into()
            }
        }
    }

    fn group_dialog(&self) -> View<'_> {
        let state = &self.drafts.strip;
        let editing = state.editing.is_some();
        let mut members = column![]
            .width(Fill)
            .spacing(7)
            .padding(iced::Padding::from(7).right(20));
        for (i, &on) in state.members.iter().enumerate() {
            members = members.push(
                checkbox(on)
                    .label(self.tab_name(i))
                    .text_size(14)
                    .size(16)
                    .on_toggle(move |on| send(C::Check(i, on))),
            );
        }
        let mut colors = row![].spacing(4);
        for i in 0..COLORS.len() {
            let selected = i == state.color;
            let chip = container(space())
                .center(22)
                .style(move |theme: &iced::Theme| container::Style {
                    background: Some(swatch(i).into()),
                    border: iced::Border::default()
                        .rounded(11)
                        .width(if selected { 3 } else { 1 })
                        .color(if selected {
                            theme.palette().primary
                        } else {
                            surface(theme, LINE)
                        }),
                    ..Default::default()
                });
            colors = colors.push(hint(
                control(chip, send(C::Color(i)), CLEAR).padding(1),
                format!("Colour {}", i + 1),
            ));
        }
        column![
            title(if editing {
                "Edit group"
            } else {
                "Create new group"
            })
            .size(17),
            hline(),
            label("Group name:"),
            field("", &state.text, |s| send(C::SetText(s)))
                .id("draft-name")
                .on_submit(send(C::SaveGroup)),
            row![
                label("Add tabs to group:"),
                space().width(Fill),
                link("Select all", send(C::CheckAll))
            ],
            hline(),
            scrollable(members).width(Fill).height(145),
            hline(),
            colors,
            label(&state.error).tone(ACCENT).height(31),
            row![
                space().width(Fill),
                btn("Cancel", M::Dismiss),
                primary(if editing { "Save" } else { "Create" }, send(C::SaveGroup))
            ]
            .spacing(8)
        ]
        .width(450)
        .spacing(8)
        .padding(8)
        .into()
    }

    fn tab_settings_dialog(&self) -> View<'_> {
        use super::runtime::OverrideChange as OC;
        use kibo::repeater::settings::FollowRedirects;

        let eff = self.effective_tab_settings(self.draft);
        let ov = self
            .project
            .draft_info
            .get(self.draft)
            .map(|i| i.overrides)
            .unwrap_or_default();
        let ch = |c: OC| M::DraftAction(Event::TabOverride(c));
        let tag = |base: &str, custom: bool| -> String {
            if custom {
                format!("{base} (custom)")
            } else {
                base.to_owned()
            }
        };
        let stream_val = if self.drafts.strip.tab_stream_draft.is_empty() {
            eff.stream_timeout_secs.to_string()
        } else {
            self.drafts.strip.tab_stream_draft.clone()
        };

        let global_timeout = self.project.repeater_settings.stream_timeout_secs;
        let mut timeout_row = row![
            label(tag(
                "Streaming timeout (s, 0 = never)",
                ov.stream_timeout_secs.is_some()
            ))
            .size(13),
            field("600", &stream_val, move |v| ch(OC::StreamTimeout(v))).width(84),
        ]
        .spacing(10)
        .align_y(Center);
        if ov.stream_timeout_secs.is_some() {
            timeout_row = timeout_row.push(label(format!("(global: {global_timeout}s)")).size(12));
        }

        let mut panel = column![
            row![
                title("Repeater tab settings").size(16),
                space().width(Fill),
                label(if ov.is_empty() {
                    "Using project defaults".to_owned()
                } else {
                    format!("{} tab override(s)", ov.override_count())
                })
                .size(12),
            ]
            .align_y(Center),
            hline(),
            bold("Connections").size(13),
            checkbox(eff.h1_reuse)
                .size(15)
                .text_size(13)
                .label(tag("Reuse HTTP/1 connections", ov.h1_reuse.is_some()))
                .on_toggle(move |v| ch(OC::H1Reuse(v))),
            checkbox(eff.h2_reuse)
                .size(15)
                .text_size(13)
                .label(tag("Reuse HTTP/2 connections", ov.h2_reuse.is_some()))
                .on_toggle(move |v| ch(OC::H2Reuse(v))),
            checkbox(eff.alpn_override)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Override ALPN to force HTTP/2",
                    ov.alpn_override.is_some()
                ))
                .on_toggle(move |v| ch(OC::AlpnOverride(v))),
            hline(),
            bold("Message modification").size(13),
            checkbox(eff.update_content_length)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Update Content-Length automatically",
                    ov.update_content_length.is_some()
                ))
                .on_toggle(move |v| ch(OC::UpdateContentLength(v))),
            checkbox(eff.unpack)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Unpack gzip/deflate/Brotli responses",
                    ov.unpack.is_some()
                ))
                .on_toggle(move |v| ch(OC::Unpack(v))),
            checkbox(eff.normalise_line_endings)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Normalise HTTP/1 line endings to CRLF",
                    ov.normalise_line_endings.is_some()
                ))
                .on_toggle(move |v| ch(OC::NormaliseLineEndings(v))),
            checkbox(eff.strip_connection)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Strip Connection header on HTTP/2",
                    ov.strip_connection.is_some()
                ))
                .on_toggle(move |v| ch(OC::StripConnection(v))),
            hline(),
            bold("Redirects").size(13),
            row![
                label(tag("Follow redirects", ov.follow_redirects.is_some())).size(13),
                pick_list(
                    FollowRedirects::ALL.as_slice(),
                    Some(eff.follow_redirects),
                    move |v| ch(OC::FollowRedirects(v))
                )
                .text_size(13),
            ]
            .spacing(10)
            .align_y(Center),
            checkbox(eff.redirect_cookies)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Process cookies in redirects",
                    ov.redirect_cookies.is_some()
                ))
                .on_toggle(move |v| ch(OC::RedirectCookies(v))),
            checkbox(eff.redirect_protocol)
                .size(15)
                .text_size(13)
                .label(tag(
                    "Follow protocol changes (HTTP ↔ HTTPS)",
                    ov.redirect_protocol.is_some()
                ))
                .on_toggle(move |v| ch(OC::RedirectProtocol(v))),
            hline(),
            timeout_row,
        ]
        .width(430)
        .spacing(7)
        .padding(8);

        if !self.drafts.strip.error.is_empty() {
            panel = panel.push(label(&self.drafts.strip.error).tone(ACCENT).size(12));
        }

        panel
            .push(hline())
            .push(
                row![
                    btn("Restore global defaults", ch(OC::RestoreDefaults)),
                    btn("Project settings…", crate::settings::Page::Repeater.open()),
                    space().width(Fill),
                    primary("Close", M::Dismiss),
                ]
                .spacing(8),
            )
            .into()
    }

    fn http_version_dialog(&self) -> View<'_> {
        use kibo::core::http_mode::HttpMode;
        let current = self.tab_http_mode(self.draft);
        let choices = [
            (HttpMode::Http1, "HTTP/1"),
            (HttpMode::Http2, "HTTP/2"),
            (HttpMode::Http2IgnoreAlpn, "HTTP/2 (ignore ALPN)"),
            (HttpMode::Auto, "Auto (negotiate via ALPN)"),
        ];
        let mut col = column![].spacing(2);
        for (mode, caption) in choices {
            let mark = if current == mode { "✓ " } else { "   " };
            col = col.push(
                control(
                    label(format!("{mark}{caption}")),
                    M::DraftAction(Event::SetHttpMode(mode)),
                    if current == mode { SELECTED } else { CLEAR },
                )
                .padding([5, 10])
                .width(Fill),
            );
        }
        col.width(240).into()
    }

    fn send_mode_dialog(&self) -> View<'_> {
        use kibo::repeater::settings::SendMode;
        let mode = self.tab_http_mode(self.draft);
        let current = self
            .group(self.draft)
            .map_or(SendMode::Current, |g| g.send_mode);
        let mut col = column![].spacing(2);
        if self.group(self.draft).is_some() {
            for choice in SendMode::ALL {
                let mark = if choice == current { "✓ " } else { "   " };
                col = col.push(
                    control(
                        label(format!("{mark}{}", choice.menu_label(mode))),
                        M::DraftAction(Event::SetGroupSendMode(self.draft, choice)),
                        if choice == current { SELECTED } else { CLEAR },
                    )
                    .padding([5, 10])
                    .width(Fill),
                );
            }
            col = col.push(hline());
        }
        col = col
            .push(
                control(
                    label("Send all tabs in sequence (separate connections)"),
                    M::DraftAction(Event::SendAll { parallel: false }),
                    CLEAR,
                )
                .padding([5, 10])
                .width(Fill),
            )
            .push(
                control(
                    label("Send all tabs in parallel"),
                    M::DraftAction(Event::SendAll { parallel: true }),
                    CLEAR,
                )
                .padding([5, 10])
                .width(Fill),
            );
        col.width(340).into()
    }

    fn history_menu_dialog(&self) -> View<'_> {
        let Some(rt) = self
            .active_http_runtime()
            .filter(|rt| !rt.history.is_empty())
        else {
            return label("No Repeater send history yet.").size(12).into();
        };
        let bounds = self.history_menu_bounds();
        let width = (bounds.width - 2. * MENU_PADDING).max(1.);
        let height = (bounds.height - 2. * MENU_PADDING).max(1.);
        let current = rt.history_pos.map_or(0, |i| i + 1);
        let header = row![
            bold("History").size(13),
            space().width(Fill),
            bold(format!("{current} / {}", rt.history.len()))
                .size(12)
                .tone(ACCENT),
        ]
        .align_y(Center)
        .height(HISTORY_BAR)
        .padding([0, 6]);

        let mut entries = column![].width(Fill);
        for (idx, snap) in rt.history.iter().enumerate().rev() {
            let active = rt.history_pos == Some(idx);
            let item = row![
                bold((idx + 1).to_string()).size(12).width(28).tone(ACCENT),
                container(
                    label(snap.summary.as_str())
                        .size(12)
                        .wrapping(text::Wrapping::None)
                )
                .clip(true)
                .width(Fill),
                bold(if active { "✓" } else { "" }).size(13).tone(ACCENT),
            ]
            .align_y(Center)
            .spacing(4);
            let action = if active {
                M::Dismiss
            } else {
                M::DraftAction(Event::HistoryJump(idx))
            };
            entries = entries.push(
                control(item, action, if active { SELECTED } else { CLEAR })
                    .padding([6, 8])
                    .height(HISTORY_ROW)
                    .width(Fill),
            );
        }

        let save = control(
            label("Save entire history…").size(12).tone(ACCENT),
            M::DraftAction(Event::ExportHistory),
            CLEAR,
        )
        .padding([5, 6])
        .height(HISTORY_BAR)
        .width(Fill);
        let list = scrollable(entries).id(HISTORY_LIST).height(Fill);
        column![header, hline(), list, hline(), save]
            .width(width)
            .height(height)
            .into()
    }
}
