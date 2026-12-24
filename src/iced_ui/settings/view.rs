use super::{
    Event, Filter,
    preferences::{Accent, Start},
    *,
};
use crate::{FileAction, tools, traffic};
use iced::{
    Center, Fill,
    widget::{column, *},
};

const WIDTH: f32 = 350.;

fn send(event: Event) -> M {
    M::Settings(event)
}
fn change(value: Change) -> M {
    send(Event::Change(value))
}
fn checked<'a>(caption: &'static str, value: bool, make: impl Fn(bool) -> Change + 'a) -> View<'a> {
    checkbox(value)
        .label(caption)
        .text_size(13.5)
        .size(16)
        .on_toggle(move |b| change(make(b)))
        .into()
}

fn section<'a>(
    heading: &'static str,
    summary: impl text::IntoFragment<'a>,
    body: impl Into<View<'a>>,
) -> View<'a> {
    let body: View<'a> = body.into();
    let content = column![title(heading).size(17), label(summary), body]
        .spacing(10)
        .width(Fill);
    paper(paper(content, WHITE).padding(17).width(Fill), LINE)
        .padding(1)
        .width(Fill)
        .into()
}

fn section_reset<'a>(
    heading: &'static str,
    summary: impl text::IntoFragment<'a>,
    reset: Change,
    body: impl Into<View<'a>>,
) -> View<'a> {
    let body: View<'a> = body.into();
    let head = row![
        title(heading).size(17),
        space().width(Fill),
        tooltip(
            control(label("↺").size(15), change(reset), CLEAR).padding([1, 6]),
            paper(label("Restore this section's defaults"), HEAD).padding(5),
            tooltip::Position::Left,
        ),
    ]
    .align_y(Center);
    let content = column![head, label(summary), body].spacing(10).width(Fill);
    paper(paper(content, WHITE).padding(17).width(Fill), LINE)
        .padding(1)
        .width(Fill)
        .into()
}

fn table_preview(striped: bool, current: bool) -> View<'static> {
    let mut rows = column![];
    for i in 0..3 {
        let background = if striped && i == 1 { BG } else { WHITE };
        rows = rows.push(
            paper(label("Data"), background)
                .center_y(28)
                .padding([0, 10])
                .width(Fill),
        );
    }
    let card = container(rows)
        .width(180)
        .height(100)
        .padding(iced::Padding::ZERO.top(14).left(14).bottom(2).right(2))
        .style(move |theme| container::Style {
            background: Some(surface(theme, SELECTED).into()),
            border: iced::Border::default()
                .rounded(7)
                .width(if current == striped { 2. } else { 1. })
                .color(surface(theme, if current == striped { ACCENT } else { LINE })),
            ..Default::default()
        });
    let name = if striped {
        "Zebra stripe"
    } else {
        "No zebra stripe"
    };
    column![
        control(card, change(Change::Zebra(striped)), CLEAR).padding(0),
        radio(name, striped, Some(current), |b| change(Change::Zebra(b)))
            .text_size(13.5)
            .size(15)
    ]
    .spacing(10)
    .into()
}

fn destination(caption: &'static str, tab: Tab, page: usize) -> View<'static> {
    btn(caption, send(Event::FocusMain(tab, page))).into()
}

impl Settings {
    fn scanner_policies(&self) -> View<'_> {
        use super::ScannerPolicyEvent as S;
        use kibo::scanner::{
            active_scan_panel::STRENGTHS,
            scanner_tool::{PolicyCatalogue, PolicyStatus, PolicyTab, THRESHOLDS},
        };

        let diag = self.engine_session.diagnostics();
        let eng_status = if self.engine_busy {
            "Checking engine availability..."
        } else {
            diag.state.label()
        };
        let eng_detail = match (&diag.state, diag.failure_reason.as_deref()) {
            (_, Some(reason)) => format!(
                "Failure: {reason} · Released {} time(s)",
                diag.release_count
            ),
            (
                kibo::engine::rust_scanner::EngineLifecycleState::Available(desc)
                | kibo::engine::rust_scanner::EngineLifecycleState::Empty(desc),
                None,
            ) => format!("{desc} · Released {} time(s)", diag.release_count),
            _ => {
                let owner = diag
                    .owner_pid
                    .map_or_else(|| "none".to_owned(), |pid| pid.to_string());
                format!(
                    "Owner PID: {owner} · Endpoint: {} · Released {} time(s)",
                    if diag.endpoint.is_empty() {
                        "none"
                    } else {
                        &diag.endpoint
                    },
                    diag.release_count
                )
            }
        };
        let engine_card = paper(
            column![
                row![
                    bold(format!("Engine lifecycle: {eng_status}")),
                    space().width(Fill),
                    btn("Check status", send(Event::Scanner(S::ProbeLocalEngine))),
                    btn("Close status", send(Event::Scanner(S::CloseEngineStatus))),
                ]
                .spacing(8)
                .align_y(Center),
                label(eng_detail).size(12),
            ]
            .spacing(4),
            WHITE,
        )
        .padding([8, 12]);

        let active_tab = self.scanner.tab;
        let status = self.scanner.active_status();
        let summary = self.scanner.active_summary();
        let status_label = status.label();

        let tab_btn = |caption: &'static str, tab: PolicyTab| {
            let on = active_tab == tab;
            if on {
                primary(caption, send(Event::Scanner(S::Tab(tab))))
            } else {
                btn(caption, send(Event::Scanner(S::Tab(tab))))
            }
        };

        let tabs = row![
            tab_btn("Passive", PolicyTab::Passive),
            tab_btn("Active policy", PolicyTab::Active),
            space().width(Fill),
            btn("Load JSON fixture", send(Event::Scanner(S::PickFile))),
        ]
        .spacing(8)
        .align_y(Center);

        let filter_val = match active_tab {
            PolicyTab::Passive => self.scanner.passive.filter(),
            PolicyTab::Active => self.scanner.active.filter(),
        };
        let filter_row = row![
            field("Filter policy rules", filter_val, |q| {
                send(Event::Scanner(S::Filter(q)))
            })
            .width(Fill),
            btn("Clear", send(Event::Scanner(S::ClearFilter))),
        ]
        .spacing(8)
        .align_y(Center);

        let bar_title = if self.scanner_busy {
            "Loading local policy fixture...".to_owned()
        } else {
            status_label
        };
        let status_bar = paper(
            column![
                row![
                    bold(bar_title),
                    space().width(Fill),
                    label(summary).size(12.5),
                ]
                .align_y(Center),
                label(PolicyCatalogue::SCOPE_NOTE).size(12),
            ]
            .spacing(4),
            WHITE,
        )
        .padding([8, 12]);

        let skipped = match active_tab {
            PolicyTab::Passive => self.scanner.passive.skipped(),
            PolicyTab::Active => self.scanner.active.skipped(),
        };

        let mut list = column![].spacing(3);
        match status {
            PolicyStatus::Unloaded => {
                list = list.push(
                    label("No local fixture loaded yet. Choose a JSON policy snapshot to inspect rules offline.")
                        .size(12.5),
                );
            }
            PolicyStatus::Unavailable(reason) => {
                list = list.push(
                    label(format!(
                        "Engine unavailable ({reason}). No cached rules are selected."
                    ))
                    .size(12.5),
                );
            }
            PolicyStatus::Empty => {
                list = list.push(
                    label("Valid catalogue loaded, but no rules are defined in this fixture.")
                        .size(12.5),
                );
            }
            PolicyStatus::Loaded => match active_tab {
                PolicyTab::Passive => {
                    let selected = self.scanner.passive.selected_index();
                    list = list.push(
                        row![
                            control(bold("On"), send(Event::Scanner(S::Sort(0))), CLEAR).width(42),
                            control(bold("ID"), send(Event::Scanner(S::Sort(1))), CLEAR).width(70),
                            control(bold("Rule"), send(Event::Scanner(S::Sort(2))), CLEAR)
                                .width(Fill),
                            control(bold("Quality"), send(Event::Scanner(S::Sort(3))), CLEAR)
                                .width(90),
                            control(bold("Threshold"), send(Event::Scanner(S::Sort(4))), CLEAR)
                                .width(90),
                        ]
                        .spacing(8)
                        .padding([2, 8]),
                    );
                    for &idx in self.scanner.passive.visible().iter().take(200) {
                        let Some(rule) = self.scanner.passive.rules().get(idx) else {
                            continue;
                        };
                        let on = selected == Some(idx);
                        let row_view = row![
                            bold(if rule.enabled { "[on]" } else { "[off]" }).width(42),
                            label(&rule.original_id).width(70),
                            label(&rule.name).width(Fill),
                            label(&rule.quality).width(90),
                            label(&rule.threshold).width(90),
                        ]
                        .spacing(8)
                        .align_y(Center);
                        list = list.push(
                            control(
                                row_view,
                                send(Event::Scanner(S::Select(Some(idx)))),
                                if on { SELECTED } else { CLEAR },
                            )
                            .padding([4, 8])
                            .width(Fill),
                        );
                    }
                }
                PolicyTab::Active => {
                    let selected = self.scanner.active.selected_index();
                    for &idx in self.scanner.active.visible().iter().take(200) {
                        let Some(rule) = self.scanner.active.rules().get(idx) else {
                            continue;
                        };
                        let on = selected == Some(idx);
                        let row_view = row![
                            bold(if rule.enabled { "[on]" } else { "[off]" }).width(42),
                            label(&rule.id).width(70),
                            label(&rule.name).width(Fill),
                            label(&rule.strength).width(90),
                            label(&rule.threshold).width(90),
                        ]
                        .spacing(8)
                        .align_y(Center);
                        list = list.push(
                            control(
                                row_view,
                                send(Event::Scanner(S::Select(Some(idx)))),
                                if on { SELECTED } else { CLEAR },
                            )
                            .padding([4, 8])
                            .width(Fill),
                        );
                    }
                }
            },
        }

        let mut bulk_row = row![
            btn("Enable all", send(Event::Scanner(S::BulkEnable(true)))),
            btn("Disable all", send(Event::Scanner(S::BulkEnable(false)))),
        ]
        .spacing(6)
        .align_y(Center);
        if active_tab == PolicyTab::Passive {
            for thr in ["LOW", "MEDIUM", "HIGH", "DEFAULT"] {
                bulk_row = bulk_row.push(btn(
                    thr,
                    send(Event::Scanner(S::BulkThreshold(thr.to_owned()))),
                ));
            }
        }

        let detail: View<'_> = match active_tab {
            PolicyTab::Passive => match (
                self.scanner.passive.selected_index(),
                self.scanner.passive.selected_rule(),
            ) {
                (Some(idx), Some(rule)) => {
                    let mut thr_row = row![label("Threshold:")].spacing(6).align_y(Center);
                    for thr in THRESHOLDS {
                        let active = rule.threshold.eq_ignore_ascii_case(thr);
                        thr_row = thr_row.push(if active {
                            primary(
                                thr,
                                send(Event::Scanner(S::SetThreshold(idx, thr.to_owned()))),
                            )
                        } else {
                            btn(
                                thr,
                                send(Event::Scanner(S::SetThreshold(idx, thr.to_owned()))),
                            )
                        });
                    }
                    paper(
                        column![
                            bold(&rule.name),
                            label(format!(
                                "Rule ID: {} · Quality: {} · Threshold: {}",
                                rule.original_id, rule.quality, rule.threshold
                            )),
                            checkbox(rule.enabled)
                                .label("Enabled in global policy")
                                .on_toggle(move |v| send(Event::Scanner(S::ToggleRule(idx, v)))),
                            thr_row,
                            label(PolicyCatalogue::SCOPE_NOTE).size(12),
                        ]
                        .spacing(6),
                        WHITE,
                    )
                    .padding([10, 12])
                    .into()
                }
                _ => paper(label("No policy entry selected"), WHITE)
                    .padding([8, 12])
                    .into(),
            },
            PolicyTab::Active => match (
                self.scanner.active.selected_index(),
                self.scanner.active.selected_rule(),
            ) {
                (Some(idx), Some(rule)) => {
                    let mut strength_row = row![label("Strength:")].spacing(6).align_y(Center);
                    for s_val in STRENGTHS {
                        let active = rule.strength.eq_ignore_ascii_case(s_val);
                        strength_row = strength_row.push(if active {
                            primary(
                                s_val,
                                send(Event::Scanner(S::SetStrength(idx, s_val.to_owned()))),
                            )
                        } else {
                            btn(
                                s_val,
                                send(Event::Scanner(S::SetStrength(idx, s_val.to_owned()))),
                            )
                        });
                    }
                    let mut thr_row = row![label("Threshold:")].spacing(6).align_y(Center);
                    for thr in THRESHOLDS {
                        let active = rule.threshold.eq_ignore_ascii_case(thr);
                        thr_row = thr_row.push(if active {
                            primary(
                                thr,
                                send(Event::Scanner(S::SetThreshold(idx, thr.to_owned()))),
                            )
                        } else {
                            btn(
                                thr,
                                send(Event::Scanner(S::SetThreshold(idx, thr.to_owned()))),
                            )
                        });
                    }
                    paper(
                        column![
                            bold(&rule.name),
                            label(format!(
                                "Rule ID: {} · Strength: {} · Threshold: {}",
                                rule.id, rule.strength, rule.threshold
                            )),
                            checkbox(rule.enabled)
                                .label("Enabled in global active policy")
                                .on_toggle(move |v| send(Event::Scanner(S::ToggleRule(idx, v)))),
                            strength_row,
                            thr_row,
                            label(PolicyCatalogue::SCOPE_NOTE).size(12),
                        ]
                        .spacing(6),
                        WHITE,
                    )
                    .padding([10, 12])
                    .into()
                }
                _ => paper(label("No policy entry selected"), WHITE)
                    .padding([8, 12])
                    .into(),
            },
        };

        let mut content = column![engine_card, tabs, filter_row, status_bar].spacing(10);
        if !skipped.is_empty() {
            content = content.push(
                label(format!(
                    "Skipped {} invalid row(s) in local fixture (first: row {} - {}).",
                    skipped.len(),
                    skipped[0].row,
                    skipped[0].reason
                ))
                .size(12),
            );
        }
        content = content
            .push(paper(scrollable(list).height(240), WHITE).padding(8))
            .push(bulk_row)
            .push(detail);

        section(
            "Scanner policy catalogue",
            "Inspect local passive and active policy fixtures offline without starting the scan engine.",
            content,
        )
    }

    fn tree(&self) -> View<'_> {
        let search = field("Search settings", &self.search, |s| send(Event::Search(s)))
            .id("settings-search");
        let mut pills = row![].spacing(6).align_y(Center);
        for (caption, kind, width) in [
            ("All", Filter::All, 72),
            ("User", Filter::User, 72),
            ("Project", Filter::Project, 82),
        ] {
            let on = self.filter == kind;
            let text = bold(caption).tone(if on { WHITE } else { INK });
            pills = pills.push(
                control(
                    container(text).center_x(width).center_y(24),
                    send(Event::Filter(kind)),
                    if on { ACCENT } else { HEAD },
                )
                .padding(0)
                .style(move |theme, status| {
                    let bg = if on {
                        ACCENT
                    } else if status == button::Status::Hovered {
                        SELECTED
                    } else {
                        HEAD
                    };
                    button::Style {
                        background: Some(surface(theme, bg).into()),
                        border: iced::Border::default()
                            .rounded(12)
                            .width(1)
                            .color(surface(theme, if on { ACCENT } else { LINE })),
                        ..Default::default()
                    }
                }),
            );
        }
        pills = pills.push(space().width(Fill));
        for (help, expand) in [("Expand all", true), ("Collapse all", false)] {
            let mark = column![
                label(if expand { "▴" } else { "▾" })
                    .size(11)
                    .line_height(0.7),
                label("━").size(15).line_height(0.38),
                label(if expand { "▾" } else { "▴" })
                    .size(11)
                    .line_height(0.7)
            ]
            .align_x(Center);
            pills = pills.push(tooltip(
                control(
                    container(mark).center_x(24).center_y(24),
                    send(Event::Expand(expand)),
                    CLEAR,
                )
                .padding(0),
                paper(label(help), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        let mut tree = column![].width(Fill);
        let mut group = None;
        let mut any = false;
        for &p in Page::ALL {
            if !p.matches(&self.search, self.filter) {
                continue;
            }
            any = true;
            if p == Page::Library {
                tree = tree
                    .push(space().height(11))
                    .push(hline())
                    .push(space().height(11));
            }
            if p.group() != group {
                group = p.group();
                if let Some(g) = group {
                    let mark = if self.expanded[g as usize] {
                        "\u{e70d}"
                    } else {
                        "\u{e76c}"
                    };
                    let line = row![
                        container(glyph(
                            mark,
                            if self.expanded[g as usize] {
                                "⌄"
                            } else {
                                "›"
                            },
                            11.
                        ))
                        .width(16),
                        label(g.label())
                    ]
                    .align_y(Center);
                    tree = tree.push(
                        control(
                            container(line).center_y(28).padding([0, 22]),
                            send(Event::Fold(g)),
                            CLEAR,
                        )
                        .padding(0)
                        .width(Fill),
                    );
                }
            }
            if group.is_some_and(|g| !self.expanded[g as usize]) {
                continue;
            }
            let indent = if group.is_some() { 40 } else { 26 };
            let text: View = if p == Page::Library {
                container(
                    row![glyph("\u{e736}", "▤", 13.), label(p.label())]
                        .spacing(8)
                        .align_y(Center),
                )
                .padding([0, 8])
                .center_y(28)
                .into()
            } else {
                container(label(p.label()))
                    .padding([0, indent])
                    .center_y(28)
                    .into()
            };
            tree = tree.push(
                container(
                    control(
                        text,
                        send(Event::Select(p)),
                        if p == self.page {
                            Color::from_rgb8(202, 218, 240)
                        } else {
                            CLEAR
                        },
                    )
                    .width(Fill)
                    .padding(0),
                )
                .padding([0, 12]),
            );
        }
        if !any {
            tree = tree.push(container(label("No matching settings")).padding(20));
        }
        paper(
            column![
                container(search).padding([0, 20]).center_y(45),
                hline(),
                container(pills).padding([0, 20]).center_y(45),
                hline(),
                scrollable(tree.padding([11, 0])).height(Fill)
            ],
            WHITE,
        )
        .width(WIDTH)
        .height(Fill)
        .into()
    }

    fn display(&self) -> View<'_> {
        let p = &self.store.current;
        let accent = row![
            label("Accent colour"),
            control(
                row![
                    container(space())
                        .width(19)
                        .height(17)
                        .style(move |_| container::background(p.accent.color_for(p.dark))),
                    label(p.accent.hex_for(p.dark))
                ]
                .spacing(8)
                .align_y(Center),
                send(Event::Accent(accent::Input::Open)),
                HEAD
            ),
            btn("Default", M::Ignore).on_press_maybe(
                (p.accent != Accent::Sand).then_some(change(Change::Accent(Accent::Sand)))
            )
        ]
        .spacing(10)
        .align_y(Center);
        let themes = row![
            label("Theme"),
            radio("Light", false, Some(p.dark), |b| change(Change::Dark(b)))
                .size(15)
                .text_size(14),
            radio("Dark", true, Some(p.dark), |b| change(Change::Dark(b)))
                .size(15)
                .text_size(14)
        ]
        .spacing(18);
        let zoom = row![
            btn("−", change(Change::Zoom(p.zoom.saturating_sub(5)))),
            label(format!("{}%", p.zoom)).width(50),
            btn("+", change(Change::Zoom(p.zoom + 5))),
            btn("Default", change(Change::Zoom(100)))
        ]
        .spacing(9)
        .align_y(Center);
        let mut sections = column![
            section(
                "Appearance",
                "Choose the theme and accent colour for tabs, buttons and links.",
                column![themes, accent].spacing(10)
            ),
            section(
                "Text size",
                "Scale the main workspace. Smaller windows automatically fit the available width and height.",
                zoom
            ),
        ];
        if cfg!(windows) {
            sections = sections.push(section(
                "Title bar appearance",
                "Use the Windows title bar or combine the window controls and top-level menu.",
                checkbox(p.merge_title)
                    .label("Merge top-level menu with system title bar")
                    .size(16)
                    .text_size(13.5)
                    .on_toggle(|b| change(Change::MergeTitle(b))),
            ));
        }
        sections.extend([
            section(
                "Table appearance",
                "The look of tables throughout Kibo.",
                row![table_preview(true,p.zebra),table_preview(false,p.zebra)].spacing(60)
            ),
            section(
                "Issues",
                "Show affected locations together or list each piece of evidence separately.",
                column![
                    row![radio("Grouped evidence",true,Some(p.group_evidence),|b|change(Change::GroupEvidence(b))).size(15).text_size(13.5),
                        radio("Ungrouped evidence",false,Some(p.group_evidence),|b|change(Change::GroupEvidence(b))).size(15).text_size(13.5)].spacing(50),
                    checked("Expand evidence groups by default", p.expand_evidence, Change::ExpandEvidence)
                ].spacing(10)
            ),
            section(
                "Title bar actions",
                "Choose the icons shown beside the tool tabs. Drag to reorder or use the arrows. Settings always comes last.",
                title_actions::editor(&p.title_actions)
            )
        ])
        .spacing(15)
        .into()
    }

    fn editor_views(&self, side: usize) -> View<'static> {
        use crate::message_view::{Mode, ViewChange};
        let views = &self.store.current.editor_views[side];
        let order = views.ordered(side == 1);
        let update = move |action| change(Change::EditorView(side, action));
        let mut rows = column![
            row![
                bold("Type").width(Fill),
                bold("Show").width(64),
                bold("Wrap text").width(94),
                bold("Order").width(84),
            ]
            .align_y(Center),
            hline()
        ]
        .spacing(4);
        for (i, &mode) in order.iter().enumerate() {
            let show = checkbox(views.shown(mode)).size(16).on_toggle_maybe(
                (mode != Mode::Raw).then_some(move |v| update(ViewChange::Show(mode, v))),
            );
            let wrap = mode.table().then(|| {
                checkbox(views.wraps(mode))
                    .size(16)
                    .on_toggle(move |v| update(ViewChange::Wrap(mode, v)))
            });
            let buttons = row![
                (i > 0).then(|| btn("↑", update(ViewChange::Move(mode, true)))),
                (i + 1 < order.len()).then(|| btn("↓", update(ViewChange::Move(mode, false)))),
            ]
            .width(84)
            .spacing(4);
            rows = rows.push(
                row![
                    label(mode.label()).width(Fill),
                    container(show).width(64),
                    column![wrap].width(94),
                    buttons,
                ]
                .height(27)
                .align_y(Center),
            );
        }
        section(
            if side == 0 {
                "Message editor request views"
            } else {
                "Message editor response views"
            },
            "Choose the tabs to show and their order. Raw is always available.",
            rows.push(hline())
                .push(btn("Restore defaults", update(ViewChange::Reset))),
        )
    }

    fn header_list(&self, side: usize) -> View<'_> {
        let headers = &self.store.current.hidden_headers[side];
        let mut names = column![].spacing(2).width(Fill);
        if headers.names.is_empty() {
            names = names.push(label("No headers selected."));
        }
        for name in &headers.names {
            names = names.push(
                row![
                    label(name.as_str()).width(Fill),
                    btn("Remove", change(Change::RemoveHeader(side, name.clone()))).padding([2, 8])
                ]
                .align_y(Center)
                .spacing(6),
            );
        }
        let add = send(Event::AddHeader(side));
        let input = field("Enter a new header", &self.header_inputs[side], move |s| {
            send(Event::HeaderInput(side, s))
        })
        .on_submit(add.clone());
        section_reset(
            if side == 0 {
                "Hide request headers"
            } else {
                "Hide response headers"
            },
            "Pretty preview can collapse these headers. The editable message keeps all headers visible.",
            Change::ResetHeaders(side),
            column![
                checked(
                    "Hide the following headers by default",
                    headers.enabled,
                    move |on| { Change::HideHeaders(side, on) }
                ),
                scrollable(container(names).padding(iced::Padding::ZERO.right(14))).height(120),
                row![
                    btn("Add", add),
                    input,
                    btn("Clear", change(Change::ClearHeaders(side)))
                ]
                .align_y(Center)
                .spacing(7)
            ]
            .spacing(8),
        )
    }

    fn editor(&self) -> View<'_> {
        use crate::message_view::CharsetMode;
        let p = &self.store.current;
        let charset = &p.body_charset;
        let font = row![
            label("Monospaced"),
            btn("−", change(Change::EditorSize(p.editor_size - 1))),
            label(format!("{} px", p.editor_size)),
            btn("+", change(Change::EditorSize(p.editor_size + 1))),
            btn("Default", change(Change::EditorSize(14)))
        ]
        .align_y(Center)
        .spacing(9);
        column![
            self.editor_views(0),
            self.editor_views(1),
            section_reset(
                "HTTP message display",
                "Choose how requests and responses appear in the editor.",
                Change::ResetEditorDisplay,
                column![
                    font,
                    hline(),
                    checked("Highlight request syntax", p.highlight[0], |v| {
                        Change::Highlight(0, v)
                    }),
                    checked("Highlight response syntax", p.highlight[1], |v| {
                        Change::Highlight(1, v)
                    }),
                    checked("Pretty print by default", p.pretty, Change::Pretty),
                    checked("Show line numbers", p.line_numbers, Change::LineNumbers),
                    checked(
                        "Hide decoded text on hover",
                        p.hide_decoded_on_hover,
                        Change::HideDecodedOnHover
                    ),
                    checked("Word wrap", p.wrap, Change::Wrap),
                    checked("Show line endings", p.endings, Change::Endings)
                ]
                .spacing(10)
            ),
            section_reset(
                "Character sets",
                "Applies to HTTP previews and new Intercept drafts. Open drafts keep their original character set.",
                Change::ResetCharset,
                column![
                    pick_list(CharsetMode::ALL, Some(charset.mode), |mode| change(Change::CharsetMode(mode)))
                        .text_size(14).width(Fill),
                    (charset.mode == CharsetMode::Specific).then(|| {
                        pick_list(charset.choices(), Some(charset.name.clone()), |name| change(Change::CharsetName(name)))
                            .text_size(14).width(Fill)
                    }),
                ].spacing(8)
            ),
            section_reset(
                "Message search",
                "Set how the editor finds text in both panels.",
                Change::ResetEditorSearch,
                column![
                    checked("Case sensitive", p.case_sensitive, Change::Case),
                    checked("Regex", p.regex, Change::Regex),
                    checked(
                        "Auto-scroll to match when text changes",
                        p.auto_scroll,
                        Change::AutoScroll
                    )
                ]
                .spacing(10)
            ),
            self.header_list(0),
            self.header_list(1),
        ]
        .spacing(15)
        .into()
    }

    fn side_panel(&self) -> View<'_> {
        let p = &self.store.current;
        let layout = column![
            checked("Dock Inspector on the left", p.inspector_left, Change::Left),
            checked(
                "Start with the Inspector collapsed",
                p.inspector_collapsed,
                Change::InspectorCollapsed
            ),
        ]
        .spacing(10);
        let mut rows = column![row![
            bold("Widget").width(Fill),
            bold("Show").width(54),
            bold("Expand").width(63),
            bold("Wrap").width(55),
            bold("Order").width(63)
        ]]
        .spacing(10);
        for (position, &index) in p.order.iter().enumerate() {
            let mut order = row![].spacing(5).width(63);
            for (symbol, target) in [
                ("↑", position.checked_sub(1)),
                ("↓", (position + 1 < p.order.len()).then_some(position + 1)),
            ] {
                let b = btn(symbol, M::Ignore)
                    .on_press_maybe(target.map(|other| change(Change::Move(position, other))))
                    .padding([2, 8]);
                order = order.push(b);
            }
            let option = |value: bool, update: fn(usize, bool) -> Change, width: u16| {
                let check = checkbox(index == 0 || value).size(16);
                let check = if index == 0 {
                    check
                } else {
                    check.on_toggle(move |v| change(update(index, v)))
                };
                container(check).width(f32::from(width)).padding([0, 12])
            };
            let line = row![
                label(traffic::INSPECTOR_WIDGETS[index]).width(Fill),
                option(p.visible[index], Change::Visible, 54),
                option(p.expanded[index], Change::Expanded, 63),
                option(p.inspector_wrap[index], Change::InspectorWrap, 55),
                order
            ]
            .align_y(Center);
            rows = rows.push(line);
        }
        column![
            section_reset(
                "Default side panel layout",
                "The Inspector opens automatically when there is enough space unless you start it collapsed.",
                Change::ResetSidePanel,
                layout,
            ),
            section_reset(
                "Inspector widgets",
                "Choose which widgets appear and in what order. Selection appears automatically for highlighted text.",
                Change::ResetInspector,
                rows,
            )
        ].spacing(15).into()
    }

    fn library(&self) -> View<'_> {
        let mut presets = column![
            row![
                field("Configuration name", &self.name, |s| send(Event::Name(s)))
                    .on_submit(send(Event::SavePreset)),
                primary("Save current", send(Event::SavePreset))
            ]
            .align_y(Center)
            .spacing(9),
            hline()
        ]
        .spacing(10);
        if self.store.presets.is_empty() {
            presets = presets.push(label("No saved configurations."));
        }
        for name in self.store.presets.keys() {
            presets = presets.push(
                row![
                    label(name).width(Fill),
                    btn("Apply", send(Event::LoadPreset(name.clone()))),
                    btn("Remove", send(Event::DeletePreset(name.clone())))
                ]
                .align_y(Center)
                .spacing(7),
            );
        }
        section(
            "Configuration library",
            "Save and reuse named sets of user preferences on this computer.",
            presets,
        )
    }
}

impl App {
    fn backup_page(&self) -> View<'_> {
        use crate::projects::backup::{Event as B, Options};
        let opts = self.settings.store.backup;
        let state = &self.projects.backup;
        let disk = self.projects.on_disk();
        let editable = disk && !state.running;
        let toggle = |caption: &'static str, on, change: fn(Options, bool) -> Options| {
            let c = checkbox(on).label(caption).size(16).text_size(13.5);
            if editable {
                c.on_toggle(move |v| M::Backup(B::Options(change(opts, v))))
            } else {
                c
            }
        };
        let minutes = state
            .invalid_minutes
            .clone()
            .unwrap_or_else(|| opts.minutes.to_string());
        let input = text_input("30", &minutes)
            .width(61)
            .size(13)
            .on_input_maybe(editable.then_some(|s| M::Backup(B::Minutes(s))));
        let mut form = column![
            row![
                toggle(
                    "Automatically back up the project every",
                    opts.enabled,
                    |o, enabled| Options { enabled, ..o }
                ),
                input,
                label(if minutes == "1" { "minute" } else { "minutes" })
            ]
            .spacing(7)
            .align_y(Center),
            container(
                column![
                    toggle("Include in-scope items only", opts.scoped, |o, scoped| {
                        Options { scoped, ..o }
                    }),
                    toggle(
                        "Show progress dialog during backups",
                        opts.progress,
                        |o, progress| Options { progress, ..o }
                    ),
                    toggle(
                        "Delete backup file on clean shutdown of Kibo",
                        opts.cleanup,
                        |o, cleanup| Options { cleanup, ..o }
                    )
                ]
                .spacing(9)
            )
            .padding(iced::Padding::ZERO.left(22)),
            hline()
        ]
        .spacing(13);
        if !disk {
            form = form
                .push(label(
                    "This project is in memory. Save it to disk to enable backups.",
                ))
                .push(btn("Save project as…", M::File(FileAction::SaveAs)));
        } else {
            if state.invalid_minutes.is_some() {
                form = form.push(
                    label("Automatic backup paused. Enter 1 to 99999 minutes.").tone(SEVERITIES[0]),
                );
            }
            if opts.scoped {
                form = form.push(label("Only in-scope traffic, its notes and scope rules are saved. Other project data is omitted."));
            }
            if state.running {
                form = form.push(bold("Backing up the project…"));
            } else {
                form = form.push(
                    row![
                        btn("Back up now", M::Backup(B::Now)),
                        link("Restore defaults", M::Backup(B::Reset))
                    ]
                    .spacing(12)
                    .align_y(Center),
                );
            }
            if !state.notice.is_empty() {
                form = form.push(label(&state.notice));
            }
        }
        section(
            "Automatic backup [disk projects only]",
            "Save a plaintext copy beside the project at regular intervals. Open a .bak file to recover it as a temporary project.",
            form,
        )
    }

    fn response_modifiers_section(&self) -> View<'_> {
        use kibo::proxy::local_listener::ResponseModifiers as RM;
        let mods = self.project.response_modifiers;
        let toggle = |caption: &'static str, on: bool, enabled: bool, f: fn(RM, bool) -> RM| {
            checkbox(on)
                .size(16)
                .text_size(13.5)
                .label(caption)
                .on_toggle_maybe(enabled.then(|| move |v| send(Event::ResponseMod(f(mods, v)))))
        };
        section(
            "Response modification",
            "Modify live HTTP responses on the fly before delivering them to the client.",
            column![
                toggle(
                    "Unhide hidden form fields",
                    mods.unhide_hidden_fields,
                    true,
                    |m, v| RM {
                        unhide_hidden_fields: v,
                        ..m
                    }
                ),
                container(toggle(
                    "Prominently highlight unhidden fields",
                    mods.highlight_unhidden,
                    mods.unhide_hidden_fields,
                    |m, v| RM {
                        highlight_unhidden: v,
                        ..m
                    }
                ))
                .padding(iced::Padding::ZERO.left(20)),
                toggle(
                    "Enable disabled form fields",
                    mods.enable_disabled_fields,
                    true,
                    |m, v| RM {
                        enable_disabled_fields: v,
                        ..m
                    }
                ),
                toggle(
                    "Remove input field length limits",
                    mods.remove_length_limits,
                    true,
                    |m, v| RM {
                        remove_length_limits: v,
                        ..m
                    }
                ),
                toggle(
                    "Remove JavaScript form validation",
                    mods.remove_js_validation,
                    true,
                    |m, v| RM {
                        remove_js_validation: v,
                        ..m
                    }
                ),
                toggle(
                    "Remove <object> tags",
                    mods.remove_object_tags,
                    true,
                    |m, v| RM {
                        remove_object_tags: v,
                        ..m
                    }
                ),
                toggle(
                    "Remove all JavaScript",
                    mods.remove_all_java_script,
                    true,
                    |m, v| RM {
                        remove_all_java_script: v,
                        ..m
                    }
                ),
                toggle(
                    "Convert HTTPS links to HTTP",
                    mods.https_links_to_http,
                    true,
                    |m, v| RM {
                        https_links_to_http: v,
                        ..m
                    }
                ),
                toggle(
                    "Remove secure flag from cookies",
                    mods.remove_secure_flag,
                    true,
                    |m, v| RM {
                        remove_secure_flag: v,
                        ..m
                    }
                ),
                toggle(
                    "Strip security headers (CSP / HSTS / X-Frame-Options)",
                    mods.strip_security_headers,
                    true,
                    |m, v| RM {
                        strip_security_headers: v,
                        ..m
                    }
                ),
            ]
            .spacing(8),
        )
    }

    fn tls_passthrough_section(&self) -> View<'_> {
        let mut list = column![].spacing(6);
        if self.project.tls_passthrough.is_empty() {
            list = list.push(label("No TLS pass-through hosts configured. All CONNECT hosts are decrypted with the Kibo CA."));
        } else {
            for (i, host) in self.project.tls_passthrough.iter().enumerate() {
                let editing = self.settings.tls_pt_editing == Some(i);
                let host_label = if editing {
                    format!("{host}  (editing)")
                } else {
                    host.clone()
                };
                list = list.push(
                    row![
                        mono(host_label).width(Fill),
                        btn(
                            "Edit",
                            send(Event::TlsPassThrough(TlsPassThroughAction::Edit(i)))
                        ),
                        btn(
                            "Remove",
                            send(Event::TlsPassThrough(TlsPassThroughAction::Remove(i)))
                        ),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
            }
        }
        let editing = self.settings.tls_pt_editing.is_some();
        let mut input_row = row![
            field(
                "Hostname or *.example.com",
                &self.settings.tls_pt_input,
                |v| send(Event::TlsPassThrough(TlsPassThroughAction::Input(v))),
            )
            .on_submit(send(Event::TlsPassThrough(TlsPassThroughAction::Add)))
            .width(280),
            primary(
                if editing { "Update" } else { "Add" },
                send(Event::TlsPassThrough(TlsPassThroughAction::Add)),
            ),
            btn(
                "Paste",
                send(Event::TlsPassThrough(TlsPassThroughAction::Paste))
            ),
        ]
        .spacing(8)
        .align_y(Center);
        if editing {
            input_row = input_row.push(btn(
                "Cancel",
                send(Event::TlsPassThrough(TlsPassThroughAction::CancelEdit)),
            ));
        }
        let mut body = column![input_row].spacing(10);
        if let Some((kind, message)) = &self.settings.tls_pt_feedback {
            let text = match kind {
                super::TlsPtFeedbackKind::Conflict => label(message).tone(SEVERITIES[0]),
                super::TlsPtFeedbackKind::Info => label(message),
            };
            body = body.push(paper(text, SELECTED).padding([6, 10]).width(Fill));
        }
        body = body.push(list).push(
            checkbox(self.project.tls_passthrough_auto_add)
                .size(16)
                .text_size(13.5)
                .label("Automatically add entries on client TLS negotiation failure")
                .on_toggle(|on| send(Event::TlsPassThrough(TlsPassThroughAction::AutoAdd(on)))),
        );
        section(
            "TLS pass-through",
            "Tunnel matching CONNECT hosts directly to the destination server without TLS interception (useful for certificate-pinned apps). Supports exact hosts, host:port, and *.domain wildcards.",
            body,
        )
    }

    fn upstream_proxy_section(&self) -> View<'_> {
        use kibo::core::upstream_proxy::ProxyType;
        let draft = &self.settings.upstream_draft;
        let count = self.project.upstream_proxies.len();
        let mut rows = column![].spacing(6);
        if self.project.upstream_proxies.is_empty() {
            rows = rows.push(label("No upstream proxy servers configured. Proxy connects directly to destination hosts."));
        } else {
            for (i, proxy) in self.project.upstream_proxies.iter().enumerate() {
                let target = if proxy.host_pattern.trim().is_empty() {
                    "* (all hosts)".to_string()
                } else {
                    proxy.host_pattern.clone()
                };
                let auth = if proxy.user.is_empty() && proxy.pass.is_empty() {
                    ""
                } else {
                    " · auth"
                };
                let editing = if self.settings.upstream_editing == Some(i) {
                    " · editing"
                } else {
                    ""
                };
                let state = if proxy.enabled { "" } else { " (off)" };
                let summary = format!(
                    "#{} {} {}:{} → {target}{auth}{state}{editing}",
                    i + 1,
                    proxy.kind,
                    proxy.host,
                    proxy.port
                );
                let text = if proxy.enabled {
                    label(summary)
                } else {
                    label(summary).tone(SEVERITIES[3])
                };
                rows = rows.push(
                    row![
                        checkbox(proxy.enabled).size(16).on_toggle(move |on| send(
                            Event::UpstreamProxy(UpstreamProxyAction::Toggle(i, on))
                        )),
                        text.width(Fill),
                        btn(
                            "Edit",
                            send(Event::UpstreamProxy(UpstreamProxyAction::Edit(i)))
                        ),
                        control(
                            label("Up"),
                            send(Event::UpstreamProxy(UpstreamProxyAction::Move(i, true))),
                            HEAD
                        )
                        .padding([4, 8])
                        .on_press_maybe((i > 0).then(|| send(Event::UpstreamProxy(
                            UpstreamProxyAction::Move(i, true)
                        )))),
                        control(
                            label("Down"),
                            send(Event::UpstreamProxy(UpstreamProxyAction::Move(i, false))),
                            HEAD
                        )
                        .padding([4, 8])
                        .on_press_maybe((i + 1 < count).then(|| send(Event::UpstreamProxy(
                            UpstreamProxyAction::Move(i, false)
                        )))),
                        btn(
                            "Remove",
                            send(Event::UpstreamProxy(UpstreamProxyAction::Remove(i)))
                        ),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
            }
        }
        let editing = self.settings.upstream_editing.is_some();
        let mut submit_row = row![
            field("Username (optional)", &draft.user, |v| {
                send(Event::UpstreamProxy(UpstreamProxyAction::User(v)))
            })
            .width(180),
            text_input("Password (optional)", &draft.pass)
                .secure(true)
                .size(13)
                .width(180)
                .on_input(|v| send(Event::UpstreamProxy(UpstreamProxyAction::Pass(v))))
                .on_submit(send(Event::UpstreamProxy(UpstreamProxyAction::Add))),
            primary(
                if editing {
                    "Update upstream proxy"
                } else {
                    "Add upstream proxy"
                },
                send(Event::UpstreamProxy(UpstreamProxyAction::Add)),
            ),
        ]
        .spacing(8)
        .align_y(Center);
        if editing {
            submit_row = submit_row.push(btn(
                "Cancel",
                send(Event::UpstreamProxy(UpstreamProxyAction::CancelEdit)),
            ));
        }
        let add_form = column![
            row![
                pick_list([ProxyType::Http, ProxyType::Socks], Some(draft.kind), |k| {
                    send(Event::UpstreamProxy(UpstreamProxyAction::Kind(k)))
                })
                .text_size(13),
                field(
                    "Destination host glob (blank = all)",
                    &draft.host_pattern,
                    |v| { send(Event::UpstreamProxy(UpstreamProxyAction::Pattern(v))) }
                )
                .width(210),
                field("Proxy host", &draft.host, |v| {
                    send(Event::UpstreamProxy(UpstreamProxyAction::Host(v)))
                })
                .width(160),
                field("Port", &draft.port, |v| {
                    send(Event::UpstreamProxy(UpstreamProxyAction::Port(v)))
                })
                .width(75),
            ]
            .spacing(8)
            .align_y(Center),
            submit_row,
        ]
        .spacing(8);
        section(
            "Upstream proxy servers",
            "Chain outbound proxy traffic through HTTP or SOCKS5 upstream proxies matched by destination host pattern.",
            column![rows, hline(), add_form].spacing(10),
        )
    }

    fn connection_timeouts(&self) -> View<'_> {
        use kibo::core::network_config::parse_three_timeouts;
        use kibo::proxy::local_listener::{HttpOptions, Timeouts};
        let http = self.project.proxy_http;
        let Timeouts {
            connect,
            normal,
            open_ended,
        } = http.timeouts;
        let initial = [connect, normal, open_ended].map(|n| n.to_string());
        let values = self.settings.timeout_draft.as_ref().unwrap_or(&initial);
        let change = |timeouts| send(Event::ProxyHttp(HttpOptions { timeouts, ..http }));
        let validation =
            parse_three_timeouts([values[0].as_str(), values[1].as_str(), values[2].as_str()]);
        let mut form = column![].spacing(10);
        for (i, caption) in ["Connect", "Normal", "Open-ended responses"]
            .into_iter()
            .enumerate()
        {
            let draft = values.clone();
            let input = text_input("0", &values[i])
                .width(106)
                .size(13)
                .on_input(move |value| {
                    let mut next = draft.clone();
                    next[i] = value;
                    send(Event::TimeoutDraft(next))
                })
                .on_submit(send(Event::ApplyTimeouts));
            form = form.push(
                row![label(caption).width(185), input, label("seconds")]
                    .align_y(Center)
                    .spacing(8),
            );
        }
        if let Err(err) = validation {
            form = form.push(label(err));
        }
        let save = primary("Apply", send(Event::ApplyTimeouts));
        section(
            "Timeouts",
            "These project settings apply to local HTTP services and WebSocket handshakes. Zero or a blank field disables the connect or normal timeout. For open-ended responses, zero uses the normal timeout.",
            form.push(
                row![
                    save,
                    btn("Cancel", send(Event::Select(Page::Connections))),
                    btn("Restore defaults", change(Timeouts::default())),
                ]
                .spacing(8),
            )
            .push(btn("HTTP settings", send(Event::Open(Page::Http)))),
        )
    }

    fn proxy_http_options(&self) -> View<'_> {
        use kibo::proxy::local_listener::HttpOptions;
        let http = self.project.proxy_http;
        let change = |options| send(Event::ProxyHttp(options));
        column![
            checkbox(http.http10_requests)
                .label("Use HTTP/1.0 in requests to server")
                .on_toggle(move |http10_requests| change(HttpOptions {
                    http10_requests,
                    ..http
                })),
            checkbox(http.http10_responses)
                .label("Use HTTP/1.0 in responses to client")
                .on_toggle(move |http10_responses| change(HttpOptions {
                    http10_responses,
                    ..http
                })),
            checkbox(http.close_responses)
                .label("Set response header \"Connection: close\"")
                .on_toggle(move |close_responses| change(HttpOptions {
                    close_responses,
                    ..http
                })),
            checkbox(http.close_requests)
                .label("Set \"Connection: close\" on requests to the local service")
                .on_toggle(move |close_requests| change(HttpOptions {
                    close_requests,
                    ..http
                })),
            checkbox(http.strip_proxy_headers)
                .label("Strip Proxy-* headers in incoming requests")
                .on_toggle(move |strip_proxy_headers| change(HttpOptions {
                    strip_proxy_headers,
                    ..http
                })),
            checkbox(http.filter_accept_encoding)
                .label("Remove unsupported encodings from Accept-Encoding headers in requests")
                .on_toggle(move |filter_accept_encoding| change(HttpOptions {
                    filter_accept_encoding,
                    ..http
                })),
            checkbox(http.strip_ws_extensions)
                .label("Strip Sec-WebSocket-Extensions headers in incoming requests")
                .on_toggle(move |strip_ws_extensions| change(HttpOptions {
                    strip_ws_extensions,
                    ..http
                })),
            label("Clear this option to allow permessage-deflate when the client and local service agree to use it."),
            checkbox(http.unpack_requests)
                .label("Unpack gzip, deflate and Brotli in requests")
                .on_toggle(move |unpack_requests| change(HttpOptions {
                    unpack_requests,
                    ..http
                })),
            checkbox(http.unpack_responses)
                .label("Unpack gzip, deflate and Brotli in responses")
                .on_toggle(move |unpack_responses| change(HttpOptions {
                    unpack_responses,
                    ..http
                })),
            checkbox(http.disable_web_interface)
                .label("Disable the local status page and CA download")
                .on_toggle(move |disable_web_interface| change(HttpOptions {
                    disable_web_interface,
                    ..http
                })),
            checkbox(http.suppress_errors)
                .label("Suppress Kibo error messages in browser")
                .on_toggle(move |suppress_errors| change(HttpOptions {
                    suppress_errors,
                    ..http
                })),
        ]
        .spacing(8)
        .into()
    }

    fn settings_page(&self) -> View<'_> {
        use kibo::proxy::local_listener::{Held, HttpOptions, InterceptWait};
        let http = self.project.proxy_http;
        let s = &self.settings;
        let p = &s.store.current;
        let entries = &self.project.entries;
        let history = || destination("HTTP history", Tab::Proxy, 1);
        let intercept_preferences = || {
            column![
            section_reset(
                "Default Proxy interception state",
                "Choose whether interception is on at the next startup. This leaves the current session unchanged.",
                Change::InterceptStartup(proxy::InterceptStart::Never),
                s.intercept_startup_controls(),
            ),
            section_reset(
                "Intercept queue",
                "By default, messages wait for Forward or Drop. Changing this setting only affects new HTTP and WebSocket messages.",
                Change::InterceptWaiting(InterceptWait::UntilDecision),
                checkbox(p.intercept_wait == InterceptWait::Timed)
                    .label(format!("Time out after {} seconds and discard unsent edits", Held::WAIT_LIMIT.as_secs()))
                    .size(16)
                    .text_size(13)
                    .on_toggle(|on| change(Change::InterceptWaiting(if on {
                        InterceptWait::Timed
                    } else {
                        InterceptWait::UntilDecision
                    }))),
            ),
        ].spacing(20)
        };
        match s.page {
            Page::Display => s.display(),
            Page::Editor => s.editor(),
            Page::SidePanel => s.side_panel(),
            Page::Library => s.library(),
            Page::Proxy if s.filter == Filter::User => intercept_preferences().into(),
            Page::Proxy => column![
                self.listener_edit_warning(),
                self.scope_check(),
                s.proxy_page(self.traffic.intercept.enabled),
                hline(),
                section(
                    "WebSocket history",
                    "Choose which stored messages appear in WebSockets history. Changing a rule enables the view filter.",
                    column![
                        checkbox(!self.project.websocket_history.hide_out)
                            .label("Show client-to-server messages")
                            .on_toggle(|on| send(Event::FrameDirection(Some(true), on))),
                        checkbox(!self.project.websocket_history.hide_in)
                            .label("Show server-to-client messages")
                            .on_toggle(|on| send(Event::FrameDirection(Some(false), on))),
                        checkbox(self.project.websocket_history.scope)
                            .label("Only show in-scope messages")
                            .on_toggle(|on| send(Event::FrameDirection(None, on))),
                        destination("WebSockets history", Tab::Proxy, 2)
                    ].spacing(8)
                ),
                hline(),
                self.match_sections(true),
                hline(),
                self.response_modifiers_section(),
                self.tls_passthrough_section(),
                hline(),
                section(
                    "Proxy history logging",
                    "Proxy listeners record full HTTP requests, responses, headers, cookies, query strings, bodies, and WebSocket messages.",
                    column![
                        row![
                            label("Record proxy requests"),
                            self.logging_picker()
                        ].spacing(12).align_y(Center),
                        checkbox(http.log_parameter_names)
                            .size(16)
                            .text_size(13.5)
                            .label("Keep query and form parameter templates indexed for quick inspection")
                            .on_toggle(move |log_parameter_names| send(Event::ProxyHttp(HttpOptions {
                                log_parameter_names,
                                ..http
                            }))),
                        label("Applies to new proxied exchanges. Imported files keep their original data."),
                        space().height(6),
                        bold("When adding a target to the scope:"),
                        radio(
                            "Stop logging out-of-scope items",
                            super::OutOfScopeAction::Stop,
                            Some(p.out_of_scope_action),
                            |v| change(Change::OutOfScopeAction(v)),
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Ask the user what to do",
                            super::OutOfScopeAction::Ask,
                            Some(p.out_of_scope_action),
                            |v| change(Change::OutOfScopeAction(v)),
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Do nothing",
                            super::OutOfScopeAction::DoNothing,
                            Some(p.out_of_scope_action),
                            |v| change(Change::OutOfScopeAction(v)),
                        )
                        .size(15)
                        .text_size(13.5),
                    ].spacing(8)
                ),
            ]
            .extend((s.filter == Filter::All).then(|| intercept_preferences().into()))
            .push(section(
                "Miscellaneous",
                "These project settings apply to proxied HTTP connections. HTTP/1.0 responses close the connection. WebSocket upgrades use HTTP/1.1.",
                column![
                    self.proxy_http_options(),
                    btn("HTTP connection reuse and streaming", send(Event::Open(Page::Http)))
                ].spacing(10)
            ))
            .push(section(
                "HTTP history",
                "Filters are saved with this project.",
                row![
                    history(),
                    btn("Filter settings", send(Event::HistoryFilter))
                ]
                .spacing(8),
            ))
            .spacing(20)
            .into(),
            Page::Scope => column![
                self.scope_controls(true),
                destination("Site map", Tab::Target, 0)
            ]
            .spacing(14)
            .into(),
            Page::Comparer => section(
                "Comparison views",
                "Choose the initial scroll behavior for each new comparison.",
                checked("Sync views in new comparisons", p.sync, Change::Sync),
            ),
            Page::Scanner => s.scanner_policies(),
            Page::Performance => section(
                "Performance monitoring",
                "Hover over FPS in the status bar to see the renderer, frame target, worker limits, queue depth and CPU drawing times.",
                checked("Show FPS, memory usage and worker activity", p.memory, Change::Memory),
            ),
            Page::Startup => section(
                "Startup behavior",
                "Choose the first tab shown when you launch Kibo.",
                column![
                    pick_list(Start::ALL, Some(p.startup), |v| change(Change::Startup(v))),
                    checked("Pause tasks when opening a project", p.pause, Change::Pause)
                ]
                .spacing(12),
            ),
            Page::Shutdown => section(
                "Shutdown behavior",
                "Kibo always asks before discarding unsaved project changes.",
                checked(
                    "Confirm exit even when there are no changes",
                    p.confirm_exit,
                    Change::ConfirmExit,
                ),
            ),
            Page::Hotkeys => s.hotkey_table(),
            Page::Tasks => {
                use kibo::core::{resource_pool::{self, DelayMode}, task_schedule};
                let mut pool_rows = column![header(&[
                    ("Resource pool", 3),
                    ("Running", 1),
                    ("Limit", 1),
                    ("Available", 1),
                    ("Delay", 2),
                    ("Throttle", 1),
                ])]
                .spacing(2);
                for (idx, pool) in self.project.resource_pools.iter().enumerate() {
                    let cap = self.pool_capacity(&pool.name);
                    let selected_row = s.selected_pool == idx;
                    let limit_label = if pool.limit_concurrent {
                        pool.concurrent.to_string()
                    } else {
                        "Unlimited".to_owned()
                    };
                    let row_view = row![
                        cell(&pool.name, 3, 22),
                        cell(cap.running_tasks.to_string(), 1, 12),
                        cell(limit_label, 1, 12),
                        cell(cap.available.to_string(), 1, 12),
                        cell(pool.request_delay_text(), 2, 14),
                        cell(pool.auto_throttle_text(), 1, 10),
                    ]
                    .align_y(Center);
                    pool_rows = pool_rows.push(
                        control(
                            row_view,
                            send(Event::SelectPool(idx)),
                            if selected_row { SELECTED } else { WHITE },
                        )
                        .width(Fill)
                        .padding([4, 6]),
                    );
                }
                let selected_pool = self.project.resource_pools.get(s.selected_pool);
                let can_delete_pool = selected_pool
                    .is_some_and(|p| p.name != resource_pool::DEFAULT_NAME);
                let mut pool_buttons = row![
                    btn("New...", send(Event::NewPool)),
                    btn("Edit", send(Event::EditPool(s.selected_pool))),
                ]
                .spacing(8);
                if can_delete_pool {
                    pool_buttons = pool_buttons.push(btn(
                        "Delete",
                        send(Event::DeletePool(s.selected_pool)),
                    ));
                }
                let mut pools_col = column![pool_buttons, pool_rows].spacing(8);
                if let Some(draft) = &s.pool_editor {
                    let mode_row = row![
                        radio(
                            "Fixed",
                            DelayMode::Fixed,
                            Some(draft.delay_mode),
                            |m| send(Event::PoolDraft(PoolDraftEvent::DelayMode(m)))
                        )
                        .size(14)
                        .text_size(12.5),
                        radio(
                            "With random variations",
                            DelayMode::Random,
                            Some(draft.delay_mode),
                            |m| send(Event::PoolDraft(PoolDraftEvent::DelayMode(m)))
                        )
                        .size(14)
                        .text_size(12.5),
                        radio(
                            "Increase delay in increments of",
                            DelayMode::Increment,
                            Some(draft.delay_mode),
                            |m| send(Event::PoolDraft(PoolDraftEvent::DelayMode(m)))
                        )
                        .size(14)
                        .text_size(12.5),
                    ]
                    .spacing(10)
                    .wrap();
                    let editor = column![
                        bold(if draft.editing_index.is_some() {
                            "Edit resource pool"
                        } else {
                            "New resource pool"
                        }),
                        field("Name", &draft.name, |v| {
                            send(Event::PoolDraft(PoolDraftEvent::Name(v)))
                        }),
                        row![
                            checkbox(draft.limit_concurrent)
                                .label("Maximum concurrent requests:")
                                .on_toggle(|b| send(Event::PoolDraft(PoolDraftEvent::LimitConcurrent(b)))),
                            field(
                                &kibo::core::resource_pool::cpu_min_threads().to_string(),
                                &draft.concurrent_text,
                                |v| send(Event::PoolDraft(PoolDraftEvent::Concurrent(v))),
                            )
                            .width(80),
                        ]
                        .spacing(8)
                        .align_y(Center),
                        row![
                            checkbox(draft.delay_on)
                                .label("Delay between requests (ms):")
                                .on_toggle(|b| send(Event::PoolDraft(PoolDraftEvent::DelayOn(b)))),
                            field("0", &draft.delay_ms_text, |v| {
                                send(Event::PoolDraft(PoolDraftEvent::DelayMs(v)))
                            })
                            .width(80),
                        ]
                        .spacing(8)
                        .align_y(Center),
                        mode_row,
                        row![
                            label("Increment (ms):").size(12),
                            field("0", &draft.increment_ms_text, |v| {
                                send(Event::PoolDraft(PoolDraftEvent::IncrementMs(v)))
                            })
                            .width(80),
                        ]
                        .spacing(8)
                        .align_y(Center),
                        row![
                            checkbox(draft.throttle_on)
                                .label("Automatic throttling")
                                .on_toggle(|b| send(Event::PoolDraft(PoolDraftEvent::ThrottleOn(b)))),
                            checkbox(draft.throttle_429)
                                .label("429")
                                .on_toggle(|b| send(Event::PoolDraft(PoolDraftEvent::Throttle429(b)))),
                            checkbox(draft.throttle_503)
                                .label("503")
                                .on_toggle(|b| send(Event::PoolDraft(PoolDraftEvent::Throttle503(b)))),
                            field("504,505", &draft.throttle_other, |v| {
                                send(Event::PoolDraft(PoolDraftEvent::ThrottleOther(v)))
                            })
                            .width(120),
                        ]
                        .spacing(8)
                        .align_y(Center)
                        .wrap(),
                        row![
                            primary("Save pool", send(Event::PoolDraft(PoolDraftEvent::Save))),
                            btn("Cancel", send(Event::PoolDraft(PoolDraftEvent::Cancel))),
                        ]
                        .spacing(8),
                    ]
                    .spacing(8)
                    .padding(10);
                    pools_col = pools_col.push(paper(editor, BG));
                }

                let next_label = match self.next_scheduled_run() {
                    Some((entry, at)) => format!(
                        "Next scheduled: {} — {} ({})",
                        at.format("%Y-%m-%d %H:%M"),
                        entry.task,
                        entry.repeat
                    ),
                    None => "Next scheduled: None".to_owned(),
                };
                let mut sched_rows = column![label(next_label).size(12.5)].spacing(6);
                for (idx, entry) in self.project.task_schedules.iter().enumerate() {
                    sched_rows = sched_rows.push(
                        row![
                            checkbox(entry.enabled)
                                .label(if entry.enabled { "Enabled" } else { "Disabled" })
                                .on_toggle(move |on| send(Event::ToggleSchedule(idx, on))),
                            mono(entry.time.clone()).width(130),
                            label(&entry.repeat).width(60),
                            label(&entry.task).width(Fill),
                            btn("Remove", send(Event::RemoveSchedule(idx))),
                        ]
                        .spacing(8)
                        .align_y(Center),
                    );
                }
                sched_rows = sched_rows.push(
                    row![
                        field("09:00", &s.schedule_time_draft, |v| send(Event::ScheduleTime(v)))
                            .width(130),
                        checkbox(s.schedule_repeat_daily)
                            .label("Daily")
                            .on_toggle(|b| send(Event::ScheduleDaily(b))),
                        field(
                            "Pause tasks / Resume tasks / URL",
                            &s.schedule_task_draft,
                            |v| send(Event::ScheduleTask(v))
                        ),
                        btn(
                            "Pause preset",
                            send(Event::ScheduleTask(task_schedule::PAUSE.into()))
                        ),
                        btn(
                            "Resume preset",
                            send(Event::ScheduleTask(task_schedule::RESUME.into()))
                        ),
                        primary("Add schedule", send(Event::AddSchedule)),
                    ]
                    .spacing(8)
                    .align_y(Center)
                    .wrap(),
                );

                let mut actions = column![
                    row![
                        radio("Start tasks", false, Some(self.new_tasks_paused), |v| {
                            send(Event::NewTasksAutostart(v))
                        })
                        .size(15)
                        .text_size(13.5),
                        radio("Pause tasks", true, Some(self.new_tasks_paused), |v| {
                            send(Event::NewTasksAutostart(v))
                        })
                        .size(15)
                        .text_size(13.5),
                    ]
                    .spacing(16),
                    row![
                        checkbox(self.paused)
                            .label("Pause tasks")
                            .on_toggle(|_| M::Pause),
                        destination("Dashboard", Tab::Dashboard, 0),
                    ]
                    .spacing(12)
                    .align_y(Center),
                ]
                .spacing(10);
                if !self.paused && !entries.is_empty() {
                    actions = actions.push(btn("Review saved headers", M::Review));
                }
                column![
                    section(
                        "New task auto-start",
                        format!(
                            "Whether a task starts as soon as it is created. {} saved HTTP exchanges available for local review.",
                            entries.len()
                        ),
                        actions,
                    ),
                    section(
                        "Resource pools",
                        "A resource pool is a set of tasks that share one allowance of network use.",
                        pools_col,
                    ),
                    section(
                        "Schedule tasks",
                        "Times at which tasks are carried out. Give HH:mm, or yyyy-MM-dd HH:mm.",
                        sched_rows,
                    ),
                ]
                .spacing(12)
                .into()
            }
            Page::Logging => section(
                "Event log",
                "Filter events for this session.",
                column![
                    checkbox(self.errors_only)
                        .label("Errors only")
                        .on_toggle(M::ErrorsOnly),
                    row![
                        destination("Event log", Tab::Dashboard, 3),
                        btn("Clear events", M::ClearEvents)
                    ]
                    .spacing(10)
                ]
                .spacing(12),
            ),
            Page::Repeater => {
                use kibo::repeater::settings::{FollowRedirects, RepeaterSettings};
                let r = self.project.repeater_settings;
                let update = |next: RepeaterSettings| send(Event::RepeaterSettings(next));
                let stream_val = s
                    .repeater_stream_draft
                    .clone()
                    .unwrap_or_else(|| r.stream_timeout_secs.to_string());
                column![
                    section(
                        "Connections",
                        "Default connection reuse and HTTP/2 ALPN behavior for new and unmodified Repeater tabs.",
                        column![
                            checkbox(r.h1_reuse)
                                .label("Reuse HTTP/1 connections")
                                .on_toggle(move |h1_reuse| update(RepeaterSettings { h1_reuse, ..r })),
                            checkbox(r.h2_reuse)
                                .label("Reuse HTTP/2 connections")
                                .on_toggle(move |h2_reuse| update(RepeaterSettings { h2_reuse, ..r })),
                            checkbox(r.alpn_override)
                                .label("Override ALPN to force HTTP/2")
                                .on_toggle(move |alpn_override| update(RepeaterSettings {
                                    alpn_override,
                                    ..r
                                })),
                        ]
                        .spacing(8)
                    ),
                    hline(),
                    section(
                        "Message modification",
                        "Automatic request preparation and response unpacking applied by Repeater.",
                        column![
                            checkbox(r.update_content_length)
                                .label("Update Content-Length automatically")
                                .on_toggle(move |update_content_length| update(RepeaterSettings {
                                    update_content_length,
                                    ..r
                                })),
                            checkbox(r.unpack)
                                .label("Unpack gzip, deflate and Brotli in responses")
                                .on_toggle(move |unpack| update(RepeaterSettings { unpack, ..r })),
                            checkbox(r.normalise_line_endings)
                                .label("Normalise HTTP/1 line endings to CRLF")
                                .on_toggle(move |normalise_line_endings| update(RepeaterSettings {
                                    normalise_line_endings,
                                    ..r
                                })),
                            checkbox(r.strip_connection)
                                .label("Strip Connection header on HTTP/2")
                                .on_toggle(move |strip_connection| update(RepeaterSettings {
                                    strip_connection,
                                    ..r
                                })),
                        ]
                        .spacing(8)
                    ),
                    hline(),
                    section(
                        "Redirects",
                        "Choose whether Repeater follows 3xx redirect responses automatically.",
                        column![
                            row![
                                label("Follow redirects"),
                                pick_list(
                                    FollowRedirects::ALL.as_slice(),
                                    Some(r.follow_redirects),
                                    move |follow_redirects| update(RepeaterSettings {
                                        follow_redirects,
                                        ..r
                                    })
                                )
                                .text_size(13)
                            ]
                            .spacing(12)
                            .align_y(Center),
                            checkbox(r.redirect_cookies)
                                .label("Process cookies in redirects")
                                .on_toggle(move |redirect_cookies| update(RepeaterSettings {
                                    redirect_cookies,
                                    ..r
                                })),
                            checkbox(r.redirect_protocol)
                                .label("Follow redirects across protocol changes (HTTP ↔ HTTPS)")
                                .on_toggle(move |redirect_protocol| update(RepeaterSettings {
                                    redirect_protocol,
                                    ..r
                                })),
                        ]
                        .spacing(8)
                    ),
                    hline(),
                    section(
                        "Streaming responses",
                        "Close open-ended or text/event-stream responses after this idle interval (0 = never).",
                        column![
                            row![
                                label("Idle timeout (seconds)"),
                                field("600", &stream_val, |v| send(Event::RepeaterStreamDraft(v)))
                                    .width(100),
                            ]
                            .spacing(12)
                            .align_y(Center),
                            row![
                                btn("Restore defaults", update(RepeaterSettings::default())),
                                destination("Open Repeater", Tab::Repeater, 0),
                                label(format!("{} tabs in this project.", self.project.drafts.len())),
                            ]
                            .spacing(10)
                            .align_y(Center)
                        ]
                        .spacing(10)
                    ),
                ]
                .spacing(20)
                .into()
            }
            Page::Sequencer => self.sequence_settings(),
            Page::Extensions => self.extensions.settings(),
            Page::Intruder => column![
                section_reset(
                    "Default Intruder side panel layout",
                    "The layout the Intruder side panel starts with.",
                    Change::ResetIntruderLayout,
                    column![
                        row![
                            column![
                                bold("Position"),
                                radio("Left", true, Some(p.intruder_left), |v| change(
                                    Change::IntruderLeft(v)
                                ))
                                .size(15)
                                .text_size(13.5),
                                radio("Right", false, Some(p.intruder_left), |v| change(
                                    Change::IntruderLeft(v)
                                ))
                                .size(15)
                                .text_size(13.5)
                            ]
                            .spacing(8)
                            .width(106),
                            vline(),
                            column![
                                bold("Display mode"),
                                radio(
                                    "Auto-expanded when there is enough space",
                                    false,
                                    Some(p.intruder_collapsed),
                                    |v| change(Change::IntruderCollapsed(v))
                                )
                                .size(15)
                                .text_size(13.5),
                                radio("Always collapsed", true, Some(p.intruder_collapsed), |v| {
                                    change(Change::IntruderCollapsed(v))
                                })
                                .size(15)
                                .text_size(13.5)
                            ]
                            .spacing(8)
                            .width(Fill)
                        ]
                        .spacing(15)
                        .height(iced::Shrink),
                        btn("Restore defaults", change(Change::ResetIntruderLayout)),
                        checkbox(p.hide_intruder_payloads_intro)
                            .label("Hide Payloads introduction when no positions are defined")
                            .on_toggle(|v| change(Change::HidePayloadsIntro(v))),
                    ]
                    .spacing(14),
                ),
                section_reset(
                    "Automatic payload placement",
                    "When Intruder places payload positions for you, each one either takes the place of the parameter's value or is added to the end of it.",
                    Change::ResetIntruderAutoPlace,
                    column![
                        radio(
                            "Replace base parameter value",
                            false,
                            Some(p.intruder_auto_place_append),
                            |v| change(Change::IntruderAutoPlace(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Append to base parameter value",
                            true,
                            Some(p.intruder_auto_place_append),
                            |v| change(Change::IntruderAutoPlace(v))
                        )
                        .size(15)
                        .text_size(13.5),
                    ]
                    .spacing(8),
                ),
                section_reset(
                    "New tab configuration",
                    "The configuration a new Intruder tab starts with.",
                    Change::ResetIntruderNewTab,
                    column![
                        radio(
                            "Use default attack configuration",
                            super::NewTab::Default,
                            Some(p.intruder_new_tab),
                            |v| change(Change::IntruderNewTab(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Copy configuration from first tab",
                            super::NewTab::FirstTab,
                            Some(p.intruder_new_tab),
                            |v| change(Change::IntruderNewTab(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Copy configuration from last tab",
                            super::NewTab::LastTab,
                            Some(p.intruder_new_tab),
                            |v| change(Change::IntruderNewTab(v))
                        )
                        .size(15)
                        .text_size(13.5),
                    ]
                    .spacing(8),
                ),
                section_reset(
                    "Behavior when closing result windows",
                    "What Intruder does with an attack when you close its results window.",
                    Change::ResetIntruderClose,
                    column![
                        bold("When closing attacks that are in progress:"),
                        radio(
                            "Continue my attack in the background",
                            0u8,
                            Some(p.intruder_close_running),
                            |v| change(Change::IntruderCloseRunning(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Delete my attack",
                            1u8,
                            Some(p.intruder_close_running),
                            |v| change(Change::IntruderCloseRunning(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Ask me what to do each time",
                            2u8,
                            Some(p.intruder_close_running),
                            |v| change(Change::IntruderCloseRunning(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        space().height(6),
                        bold("When closing finished attacks:"),
                        radio(
                            "Save my attack to the project file",
                            0u8,
                            Some(p.intruder_close_finished),
                            |v| change(Change::IntruderCloseFinished(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Keep in memory",
                            1u8,
                            Some(p.intruder_close_finished),
                            |v| change(Change::IntruderCloseFinished(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Delete my attack",
                            2u8,
                            Some(p.intruder_close_finished),
                            |v| change(Change::IntruderCloseFinished(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Ask me what to do each time",
                            3u8,
                            Some(p.intruder_close_finished),
                            |v| change(Change::IntruderCloseFinished(v))
                        )
                        .size(15)
                        .text_size(13.5),
                    ]
                    .spacing(8),
                ),
                section_reset(
                    "Predefined payload lists",
                    "Where Intruder's ready-made payload lists come from. Each text file in a custom directory is offered as a list, one payload per line.",
                    Change::ResetIntruderLists,
                    column![
                        radio(
                            "Use the built-in payload lists",
                            false,
                            Some(p.intruder_lists_custom),
                            |v| change(Change::IntruderListsCustom(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        radio(
                            "Load payload lists from a custom directory",
                            true,
                            Some(p.intruder_lists_custom),
                            |v| change(Change::IntruderListsCustom(v))
                        )
                        .size(15)
                        .text_size(13.5),
                        container(
                            row![
                                field(
                                    "Directory containing .txt payload lists",
                                    &p.intruder_lists_dir,
                                    |v| change(Change::IntruderListsDir(v)),
                                )
                                .width(Fill),
                                btn("Select directory ...", send(Event::PickIntruderListsDir)),
                            ]
                            .spacing(8)
                            .align_y(Center),
                        )
                        .padding(iced::Padding::default().left(22.)),
                    ]
                    .spacing(8),
                ),
                section(
                    "Saved results",
                    format!("{} archived results available.", self.tools.archive.len()),
                    column![
                        checkbox(self.tools.archive.failed)
                            .label("Failed only")
                            .on_toggle(|v| M::Archive(tools::archive::Event::Failed(v))),
                        destination("Saved results", Tab::Intruder, 0)
                    ]
                    .spacing(10),
                )
            ]
            .spacing(14)
            .into(),
            Page::Collaborator => column![
                section(
                    "about",
                    "The collaborator captures out-of-band interactions: a DNS, HTTP or SMTP \
                     callback that a target makes to a hostname injected by the scanner. This is \
                     how blind vulnerabilities such as server-side request forgery, blind \
                     cross-site scripting and Log4Shell are confirmed: the evidence is the target \
                     contacting a host that only the scanner knew about.",
                    label(format!(
                        "{} local interactions in this project.",
                        self.project.interactions.len()
                    )),
                ),
                section(
                    "collaborator server",
                    "Use the public default for convenience, or a self-hosted interactsh server \
                     when an engagement forbids any target interaction from transiting a third \
                     party. The interaction contents are encrypted to this client either way, but \
                     a self-hosted server keeps everything, including the callbacks themselves, \
                     under your control. An authentication token is only needed if your server \
                     requires one.",
                    column![
                        field(
                            "server URL",
                            &p.collaborator_server,
                            |v| change(Change::CollaboratorServer(v)),
                        )
                        .width(Fill),
                        field(
                            "auth token",
                            &p.collaborator_token,
                            |v| change(Change::CollaboratorToken(v)),
                        )
                        .width(Fill),
                        field(
                            "polling address override",
                            &p.collaborator_polling,
                            |v| change(Change::CollaboratorPolling(v)),
                        )
                        .width(Fill),
                        checked(
                            "Poll over plain HTTP",
                            p.collaborator_poll_http,
                            Change::CollaboratorPollHttp
                        ),
                        checked(
                            "Collaborator disabled",
                            p.collaborator_disabled,
                            Change::CollaboratorDisabled
                        ),
                        row![
                            btn(
                                "apply and restart",
                                M::Tool(tools::Event::Collab(tools::collaborator::Event::Apply))
                            ),
                            destination("View interactions", Tab::Collaborator, 0)
                        ]
                        .spacing(10),
                    ]
                    .spacing(10),
                ),
            ]
            .spacing(14)
            .into(),
            Page::Backup => self.backup_page(),
            Page::Browser => {
                use kibo::proxy::{browser_flags, browser_installer, embedded_browser};
                let home = embedded_browser::home_dir();
                let detected = embedded_browser::find_binary(&home);
                let detected_driver = embedded_browser::find_driver(&home);
                let active_port = s.running_ports().next();
                let default_data = browser_flags::default_data_dir().display().to_string();
                let default_log = browser_flags::default_log_dir().display().to_string();
                let active_data_dir = if p.browser_data_folder.trim().is_empty() {
                    default_data.clone()
                } else {
                    p.browser_data_folder.trim().to_string()
                };
                let effective_profile_note = if p.browser_store_data {
                    format!("Effective profile mode: Persistent ({active_data_dir})")
                } else {
                    format!(
                        "Effective profile mode: Temporary (isolated temp directory deleted on close; persistent data in {active_data_dir} is preserved)"
                    )
                };
                let mut data_col = column![
                    checkbox(p.browser_store_data)
                        .size(16)
                        .text_size(13.5)
                        .label("Store browser data")
                        .on_toggle(|v| change(Change::BrowserStoreData(v))),
                    label(effective_profile_note).size(12),
                    label(if p.browser_store_data {
                        "Live crawl preview uses a separate temporary browser to protect saved data."
                    } else {
                        "Temporary browser sessions allow local DevTools preview for the selected site."
                    }).size(12),
                    row![
                        label("Browser data folder").width(150),
                        field(&default_data, &p.browser_data_folder, |v| {
                            change(Change::BrowserDataFolder(v))
                        })
                        .width(Fill),
                        btn("Select folder ...", send(Event::PickBrowserDataDir)),
                        btn("Clear all", send(Event::ClearBrowserData)),
                    ]
                    .spacing(8)
                    .align_y(Center),
                ]
                .spacing(10);
                if s.confirm_clear_browser {
                    data_col = data_col.push(
                        paper(
                            row![
                                label(format!("Remove all stored browser profile data in {active_data_dir}?")).width(Fill),
                                btn("Cancel", send(Event::CancelClearBrowserData)),
                                primary("Clear all", send(Event::ConfirmClearBrowserData)),
                            ]
                            .spacing(8)
                            .align_y(Center),
                            HEAD,
                        )
                        .padding(10),
                    );
                }
                let driver_note = match &detected_driver {
                    Some(d) => format!("Driver: {}", d.display()),
                    None => "Driver: not found (scans require chromedriver)".to_string(),
                };
                let binary_summary = match &detected {
                    Some(path) => format!(
                        "Detected Chromium-based browser: {} ({driver_note}). Launches with an isolated profile routed through the active proxy listener and pinned to the Kibo CA SPKI.",
                        path.display()
                    ),
                    None => format!(
                        "No bundled or system Chromium/Chrome/Brave binary was detected ({driver_note}). Download Kibo's browser or install Chrome/Chromium/Brave."
                    ),
                };
                let mut actions = row![].spacing(8).align_y(Center);
                if let Some(port) = active_port {
                    actions = actions.push(primary(
                        format!("Launch proxied browser (:{port})"),
                        M::LaunchProxiedBrowser(port),
                    ));
                }
                if detected.is_none() && browser_installer::supported() {
                    actions = actions.push(btn("Download browser…", M::PromptInstallBrowser));
                }
                if self.os_browser_sessions.iter().any(|b| b.running) {
                    actions = actions.push(btn("Close running browser", M::CloseBrowserSession));
                }
                actions = actions
                    .push(btn("Proxy settings", send(Event::Open(Page::Proxy))))
                    .push(btn("Import traffic", M::File(FileAction::Traffic)));
                column![
                    section_reset(
                        "Browser data",
                        "Browser data (cookies, local storage, bookmarks) is kept in this folder between launches when enabled. Clear it for a clean testing profile.",
                        Change::ResetBrowserData,
                        data_col,
                    ),
                    section_reset(
                        "Browser running",
                        "Control sandboxing and GPU rendering for Kibo's embedded testing browser.",
                        Change::ResetBrowserRunning,
                        column![
                            checkbox(p.browser_no_sandbox)
                                .size(16)
                                .text_size(13.5)
                                .label("Allow Kibo's browser to run without a sandbox")
                                .on_toggle(|v| change(Change::BrowserNoSandbox(v))),
                            label("Warning: running without the browser sandbox increases exposure to hostile web content. Use only on systems where the sandbox cannot start.").size(12),
                            checkbox(p.browser_gpu)
                                .size(16)
                                .text_size(13.5)
                                .label("Use the GPU")
                                .on_toggle(|v| change(Change::BrowserGpu(v))),
                        ]
                        .spacing(8),
                    ),
                    section_reset(
                        "Browser logging",
                        "Record Chromium debug and NetLog files to diagnose connection or certificate issues.",
                        Change::ResetBrowserLogging,
                        column![
                            checkbox(p.browser_log)
                                .size(16)
                                .text_size(13.5)
                                .label("Log browser communication")
                                .on_toggle(|v| change(Change::BrowserLog(v))),
                            row![
                                label("Log folder").width(150),
                                field(&default_log, &p.browser_log_folder, |v| {
                                    change(Change::BrowserLogFolder(v))
                                })
                                .width(Fill),
                                btn("Select folder ...", send(Event::PickBrowserLogDir)),
                            ]
                            .spacing(8)
                            .align_y(Center),
                        ]
                        .spacing(10),
                    ),
                    section_reset(
                        "Testing browser",
                        binary_summary,
                        Change::ResetBrowserTesting,
                        column![
                            checkbox(p.browser_relax_security)
                                .size(16)
                                .text_size(13.5)
                                .label("Relax browser security while testing")
                                .on_toggle(|v| change(Change::BrowserRelaxSecurity(v))),
                            label("Allows cross-origin reads, mixed HTTP/HTTPS sub-resources, insecure localhost, private network requests, and pop-ups so the proxy can observe all traffic.").size(12),
                            actions,
                        ]
                        .spacing(10),
                    ),
                ]
                .spacing(20)
                .into()
            }
            Page::Sessions => section(
                "Saved messages",
                "Inspect cookies and headers from saved requests in the side panel.",
                row![
                    btn("Side panel", send(Event::Open(Page::SidePanel))),
                    history()
                ]
                .spacing(10),
            ),
            Page::Http => {
                use kibo::proxy::local_listener::HttpOptions;
                let http = self.project.proxy_http;
                let change = |next| send(Event::ProxyHttp(next));
                let reuse = if http.close_requests || http.http10_requests {
                    "Connection reuse is paused while Proxy sends HTTP/1.0 or Connection: close to the local service."
                } else {
                    "Each listener can keep one idle connection to its local service for 30 seconds."
                };
                column![
                    section("HTTP/1", reuse, column![
                        checkbox(http.keep_alive)
                            .label("Use keep-alive for HTTP/1 if the server supports it")
                            .on_toggle(move |keep_alive| change(HttpOptions { keep_alive, ..http })),
                        row![btn("Proxy settings", send(Event::Open(Page::Proxy))), btn("Timeouts", send(Event::Open(Page::Connections)))].spacing(8)
                    ].spacing(10)),
                    section("Streaming responses",
                        "Send events to the client as they arrive. History records the size after the stream ends. Event data stays out of history.",
                        checkbox(http.stream_events)
                            .label("Stream text/event-stream responses from the local service")
                            .on_toggle(move |stream_events| change(HttpOptions { stream_events, ..http }))),
                    section("Response handling", "These project settings apply to local HTTP services. Streamed events keep their original encoding.",
                        checkbox(http.unpack_responses)
                            .label("Unpack gzip, deflate and Brotli in responses")
                            .on_toggle(move |unpack_responses| change(HttpOptions { unpack_responses, ..http }))),
                    row![history(), btn("Message editor", send(Event::Open(Page::Editor)))].spacing(8)
                ].spacing(12).into()
            }
            Page::Connections => column![
                self.upstream_proxy_section(),
                self.connection_timeouts(),
            ]
            .spacing(15)
            .into(),
            Page::Dns => {
                let dns = &self.project.dns;
                let mode = match dns.mode.as_str() {
                    "ipv4" => "ipv4",
                    "ipv6" => "ipv6",
                    _ => "system",
                };
                let mut rows = column![
                    row![
                        label("Preferred address family"),
                        pick_list(["system", "ipv4", "ipv6"], Some(mode), |v| send(Event::DnsMode(v)))
                    ].spacing(10).align_y(Center),
                    row![
                        field("Host name", &s.dns_draft[0], |v| send(Event::DnsHost(v))),
                        field("IPv4 or IPv6 address", &s.dns_draft[1], |v| send(Event::DnsAddress(v)))
                            .on_submit(send(Event::SaveDns)),
                        btn("Add or update", send(Event::SaveDns))
                    ].spacing(8).align_y(Center)
                ].spacing(10);
                for (host, ip) in &dns.overrides {
                    rows = rows.push(row![
                        label(host).width(Fill), label(ip.to_string()).width(Fill),
                        btn("Remove", send(Event::RemoveDns(host.clone())))
                    ].spacing(8).align_y(Center));
                }
                section("DNS for Chat API connections", format!(
                    "{} unique host names in the project. Overrides apply to HTTPS providers and upstream proxy hosts. Certificate validation uses the original provider name.",
                    entries.iter().filter_map(|e| e.url.host_str()).collect::<std::collections::HashSet<_>>().len()
                ), rows)
            }
            Page::Tls => {
                let summary = format!(
                    "{} saved HTTPS exchanges. Configure local TLS versions in Proxy settings.",
                    entries.iter().filter(|e| e.url.scheme() == "https").count()
                );
                section(
                    s.page.label(),
                    summary,
                    row![
                        history(),
                        destination("Site map", Tab::Target, 0),
                        btn("Message editor", send(Event::Open(Page::Editor)))
                    ]
                    .spacing(8),
                )
            }
            Page::Updates => section(
                "Kibo",
                format!(
                    "Desktop version {}. Updates are installed manually.",
                    env!("CARGO_PKG_VERSION")
                ),
                destination("Discover", Tab::Discover, 0),
            ),
            Page::Temporary => section(
                "System temporary directory",
                std::env::temp_dir().display().to_string(),
                label(format!(
                    "User settings file\n{}",
                    s.file
                        .as_ref()
                        .map_or_else(|| "Session only".into(), |path| path.display().to_string())
                )),
            ),
        }
    }

    pub(crate) fn settings_view(&self) -> View<'_> {
        let s = &self.settings;
        let mut crumb = row![].align_y(Center).spacing(13);
        if let Some(g) = s.page.group() {
            crumb = crumb
                .push(label(g.label()))
                .push(glyph("\u{e76c}", "›", 10.));
        }
        let header = crumb
            .push(label(s.page.label()))
            .push(space().width(Fill))
            .push(control(
                row![label("Manage global settings"), label("⋮").size(19)]
                    .spacing(12)
                    .align_y(Center),
                send(Event::Manage),
                CLEAR,
            ));
        let mut body = column![
            paper(header, WHITE)
                .padding(iced::Padding::ZERO.left(20).right(10))
                .center_y(45),
            hline()
        ];
        if !s.notice.is_empty() {
            body = body.push(
                paper(label(&s.notice), SELECTED)
                    .width(Fill)
                    .padding([8, 19]),
            );
        }
        let padding = if s.page == Page::Proxy {
            iced::Padding::new(20.).right(0)
        } else {
            iced::Padding::new(18.)
        };
        let content = container(self.settings_page()).padding(padding).width(Fill);
        body = if s.page == Page::Hotkeys {
            body.push(content.height(Fill))
        } else if s.page == Page::Proxy {
            let width = (s.width - WIDTH - 12.).max(885.);
            body.push(
                scrollable(content.width(width))
                    .direction(scrollable::Direction::Both {
                        vertical: Default::default(),
                        horizontal: Default::default(),
                    })
                    .id("settings-page")
                    .width(Fill)
                    .height(Fill),
            )
        } else {
            body.push(scrollable(content).id("settings-page").height(Fill))
        };
        let base = paper(
            row![s.tree(), vline(), body.width(Fill)],
            if s.page == Page::Proxy { WHITE } else { BG },
        )
        .width(Fill)
        .height(Fill);
        if let Some(picker) = &s.accent {
            return stack![base, picker.view()].into();
        }
        if let Some(dialog) = s.match_dialog(true).or_else(|| s.proxy_dialog()) {
            return stack![base, dialog].into();
        }
        if s.recording() {
            return stack![base, s.hotkey_dialog()].into();
        }
        if !s.manage {
            if s.page == Page::Proxy {
                return mouse_area(base).on_move(M::SettingsPointer).into();
            }
            return base.into();
        }
        let mut menu = column![].width(255);
        for (text, event) in [
            ("Load user settings", Event::Import),
            ("Save user settings", Event::Export),
            ("Save Rust user settings", Event::ExportRustUser),
            ("Restore user defaults", Event::Defaults),
            (
                "Load project settings",
                Event::ProjectSettings(ProjectAction::Load),
            ),
            (
                "Save Rust Proxy settings",
                Event::ProjectSettings(ProjectAction::SaveRust),
            ),
            (
                "Save project settings",
                Event::ProjectSettings(ProjectAction::Save),
            ),
            (
                "Restore project defaults…",
                Event::ProjectSettings(ProjectAction::Restore),
            ),
            ("Load project scope", Event::ScopeFile(false)),
            ("Save project scope", Event::ScopeFile(true)),
            ("Configuration library", Event::Open(Page::Library)),
        ] {
            menu = menu.push(
                control(label(text), send(event), CLEAR)
                    .padding([7, 11])
                    .width(Fill),
            );
        }
        let menu = opaque(paper(paper(menu, WHITE).padding(4), LINE).padding(1));
        stack![
            base,
            mouse_area(space().width(Fill).height(Fill)).on_press(send(Event::Select(s.page))),
            container(menu).align_right(Fill).padding([46, 18])
        ]
        .into()
    }
}
