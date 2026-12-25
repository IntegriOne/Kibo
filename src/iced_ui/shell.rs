use super::*;
use FileAction as F;
use Message as M;
use Popup as P;
use iced::{
    Bottom, Center, Color, Fill, Left, Right, Top, mouse,
    widget::{column, *},
};

impl App {
    pub(super) fn view(&self) -> View<'_> {
        let width = self.width / self.zoom;
        let header = self.menu_bar();
        let tabs = self.tab_order.iter().fold(row![], |r, top_tab| {
            let (caption, active, is_proxy) = match top_tab {
                TopTab::Builtin(t) => (
                    t.label().to_owned(),
                    self.active_extension_tab.is_none() && self.tab == *t,
                    *t == Tab::Proxy,
                ),
                TopTab::Extension(ext_id) => {
                    let Some(ext_name) = self.extensions.extension_tab_label(ext_id) else {
                        return r;
                    };
                    (
                        ext_name.to_owned(),
                        self.active_extension_tab.as_deref() == Some(ext_id.as_str()),
                        false,
                    )
                }
            };
            let dragging = self.dragging_tab.as_ref() == Some(top_tab);
            let item = container(label(caption).wrapping(text::Wrapping::None))
                .height(33)
                .align_y(iced::alignment::Vertical::Center)
                .padding([0, 16]);
            let underline = bar(if active || dragging { ACCENT } else { CLEAR }, Fill, 3);
            let surface_bg = if dragging {
                SELECTED
            } else if active {
                BG
            } else {
                CLEAR
            };
            let visual = paper(
                iced::widget::column![item, underline].width(iced::Length::Shrink),
                surface_bg,
            );
            let widget: View = mouse_area(visual)
                .on_press(M::TabDragStart(top_tab.clone()))
                .on_enter(M::TabDragHover(top_tab.clone()))
                .on_release(M::TabDragEnd)
                .interaction(if dragging {
                    mouse::Interaction::Grabbing
                } else {
                    mouse::Interaction::Pointer
                })
                .into();
            if is_proxy {
                r.push(proxy_badge(self, widget, 49.))
            } else {
                r.push(widget)
            }
        });
        let strip = scrollable(tabs)
            .id("tool-tabs")
            .direction(scrollable::Direction::Horizontal(
                scrollable::Scrollbar::new().width(1).scroller_width(1),
            ))
            .height(36)
            .width(Fill);
        let mut tabs = row![strip].width(Fill);
        let actions_width =
            27. * (self.settings.store.current.title_actions.len() + 1) as f32 + 12.;
        if width - actions_width < 1280. || self.tab_order.len() > Tab::ALL.len() {
            for (symbol, delta, hint) in [
                ("‹", -240., "Scroll tabs left"),
                ("›", 240., "Scroll tabs right"),
            ] {
                tabs = tabs.push(tooltip(
                    control(
                        container(label(symbol).size(21)).center_x(24).center_y(36),
                        M::ScrollTabs(delta),
                        CLEAR,
                    )
                    .padding(0),
                    paper(label(hint), HEAD).padding(6),
                    tooltip::Position::Bottom,
                ));
            }
        }

        let icons = self.title_actions();
        let body = if let Some(ext_id) = self.active_extension_tab.as_deref() {
            self.extensions.extension_tab_view(ext_id)
        } else {
            match self.tab {
                Tab::Chat => self.chat_view(false),
                Tab::Dashboard => self.dashboard(),
                Tab::Extensions => self.extensions.view(self.page()),
                Tab::Target | Tab::Proxy | Tab::Logger | Tab::Organizer => self.traffic_view(),
                _ => self.tool_view(),
            }
        };
        let mut center = column![];
        if self.active_extension_tab.is_none()
            && !matches!(self.tab, Tab::Dashboard | Tab::Intruder)
            && !self.tab.pages().is_empty()
        {
            center = center.push(self.subnav()).push(hline());
        }
        center = center.push(container(body).width(Fill).height(Fill));
        let workspace = self.with_bottom_panel(center.height(Fill).into());
        let workspace: View = if let Some(chat_w) = self.chat_dock_width_for(width) {
            if self.chat_dock_anim.is_some() {
                if chat_w <= 0.5 {
                    workspace
                } else if chat_w >= width - 1.5 {
                    if self.tab == Tab::Chat {
                        workspace
                    } else {
                        container(self.chat_view(true))
                            .width(Fill)
                            .height(Fill)
                            .into()
                    }
                } else {
                    let left_w = (width - chat_w - 1.0).max(0.0);
                    let left_content: View = if self.tab == Tab::Chat {
                        paper(space().width(Fill).height(Fill), BG).into()
                    } else {
                        workspace
                    };
                    let left_pane = container(left_content).width(left_w).height(Fill).clip(true);
                    let chat_pane = container(self.chat_view(self.tab != Tab::Chat))
                        .width(chat_w)
                        .height(Fill)
                        .clip(true);
                    row![left_pane, vline(), chat_pane]
                        .width(Fill)
                        .height(Fill)
                        .into()
                }
            } else if self.chat.dock && self.tab != Tab::Chat {
                let chat_pane = container(self.chat_view(true)).width(chat_w);
                row![container(workspace).width(Fill), vline(), chat_pane].into()
            } else {
                workspace
            }
        } else {
            workspace
        };
        let chat = control(
            bold("AI"),
            M::Chat(chat::Action::Dock),
            if self.chat.dock { SELECTED } else { CLEAR },
        );
        let footer = self.footer();
        let main = paper(
            column![
                header,
                row![tabs, chat, icons, space().width(12)].width(Fill),
                hline(),
                workspace,
                hline(),
                paper(footer, BG).padding([0, 15]).center_y(40).width(Fill)
            ],
            WHITE,
        )
        .width(Fill)
        .height(Fill);
        let framed = !self.maximized;
        let main: View = container(main)
            .padding(if framed { 1 } else { 0 })
            .width(Fill)
            .height(Fill)
            .style(move |theme: &iced::Theme| {
                let dark = theme.extended_palette().is_dark;
                let stroke = if dark {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.14)
                } else {
                    Color::from_rgba(0.0, 0.0, 0.0, 0.14)
                };
                container::Style {
                    border: iced::Border {
                        color: if framed { stroke } else { Color::TRANSPARENT },
                        width: if framed { 1.0 } else { 0.0 },
                        radius: 0.0.into(),
                    },
                    ..Default::default()
                }
            })
            .into();
        let mut layers = stack![main];
        if !self.maximized {
            use mouse::Interaction as Cursor;
            use window::Direction::*;
            const EDGE: f32 = 6.;
            const TOP_EDGE: f32 = 5.;
            const CORNER: f32 = 10.;
            let edge_handle = |w: iced::Length,
                               h: iced::Length,
                               ax: iced::alignment::Horizontal,
                               ay: iced::alignment::Vertical,
                               dir: window::Direction,
                               cursor: Cursor|
             -> View<'static> {
                container(
                    mouse_area(space().width(w).height(h))
                        .on_press(M::Window(Window::Resize(dir)))
                        .interaction(cursor),
                )
                .width(Fill)
                .height(Fill)
                .align_x(ax)
                .align_y(ay)
                .into()
            };
            // Always provide left/right/bottom resize edges & bottom corners across Windows, Linux, and macOS.
            // Add top edge & top corners when using the frameless merged title bar (no OS titlebar above).
            if self.settings.merged_title() {
                layers = layers.push(edge_handle(
                    Fill,
                    TOP_EDGE.into(),
                    Left,
                    Top,
                    North,
                    Cursor::ResizingVertically,
                ));
            }
            layers = layers
                .push(edge_handle(Fill, EDGE.into(), Left, Bottom, South, Cursor::ResizingVertically))
                .push(edge_handle(EDGE.into(), Fill, Left, Top, West, Cursor::ResizingHorizontally))
                .push(edge_handle(EDGE.into(), Fill, Right, Top, East, Cursor::ResizingHorizontally));
            if self.settings.merged_title() {
                layers = layers
                    .push(edge_handle(
                        CORNER.into(),
                        CORNER.into(),
                        Left,
                        Top,
                        NorthWest,
                        Cursor::ResizingDiagonallyDown,
                    ))
                    .push(edge_handle(
                        CORNER.into(),
                        CORNER.into(),
                        Right,
                        Top,
                        NorthEast,
                        Cursor::ResizingDiagonallyUp,
                    ));
            }
            layers = layers
                .push(edge_handle(CORNER.into(), CORNER.into(), Left, Bottom, SouthWest, Cursor::ResizingDiagonallyUp))
                .push(edge_handle(CORNER.into(), CORNER.into(), Right, Bottom, SouthEast, Cursor::ResizingDiagonallyDown));
        }
        if let Some(P::Menu(menu)) = self.popup {
            layers = layers.push(menu.overlay(self));
        } else if let Some(p) = self.popup
            && !matches!(p, P::Draft(drafts::Dialog::Rename) | P::ReviewName)
        {
            let shade = matches!(
                p,
                P::Exit
                    | P::Extension(_)
                    | P::ChooseProject
                    | P::Report
                    | P::OutOfScopePrompt
                    | P::ShowInBrowser
                    | P::Filter
                    | P::Intercept(traffic::intercept::Menu::RecordIssue)
            );
            let background = if shade {
                Color::BLACK.scale_alpha(0.18)
            } else {
                CLEAR
            };
            layers = layers.push(opaque(
                mouse_area(
                    container(space().width(Fill).height(Fill))
                        .style(move |_| container::Style::default().background(background)),
                )
                .on_press(if shade { M::Ignore } else { M::Dismiss }),
            ));
            let live_height = (self.height / self.zoom - 36.).clamp(1., 488.);
            let dialog = self.dialog(p);
            let intercept_context = matches!(
                p,
                P::Intercept(
                    traffic::intercept::Menu::LiveContext(_)
                        | traffic::intercept::Menu::ArchiveContext(_)
                )
            );
            let dialog: View = if intercept_context {
                container(scrollable(dialog).width(250).height(iced::Length::Shrink))
                    .max_height(live_height)
                    .into()
            } else {
                dialog
            };
            let menu = opaque(container(dialog).padding(12).style(|theme| {
                container::Style {
                    background: Some(surface(theme, WHITE).into()),
                    border: iced::Border::default()
                        .width(1)
                        .color(surface(theme, LINE))
                        .rounded(5),
                    // Blurred shadows accumulate over the dialog on partial Tiny-Skia redraws.
                    shadow: iced::Shadow::default(),
                    ..Default::default()
                }
            }));
            if let P::Intercept(
                kind @ (traffic::intercept::Menu::Forward
                | traffic::intercept::Menu::Drop
                | traffic::intercept::Menu::More),
            ) = p
            {
                use traffic::intercept::Menu;
                let w = traffic::intercept::button_width(width);
                let x = match kind {
                    Menu::Forward => 2. * w,
                    Menu::Drop => 3. * w + 10.,
                    _ => (width - 266.).max(0.),
                };
                let y = 155. + self.intercept_banner_height();
                layers = layers.push(pin(menu).x(x).y(y));
            } else if intercept_context {
                let point = self.context_point;
                layers = layers.push(
                    pin(menu).x(point.x.min((width - 278.).max(0.))).y(point
                        .y
                        .min((self.height / self.zoom - live_height - 28.).max(0.))),
                );
            } else if p == P::Palette {
                layers = layers.push(pin(menu).x(width - 688.).y(75));
            } else if p == P::Archive(crate::tools::archive::Dialog::RowMenu) {
                let point = self.context_point;
                layers = layers.push(
                    pin(menu)
                        .x(point.x.min((width - 356.).max(0.)))
                        .y(point.y.min((self.height / self.zoom - 170.).max(0.))),
                );
            } else if matches!(p, P::SiteMenu | P::ReviewMenu(_)) {
                let point = self.context_point;
                layers = layers.push(
                    pin(menu)
                        .x(point.x.min((width - 258.).max(0.)))
                        .y(point.y.min((self.height / self.zoom - 202.).max(0.))),
                );
            } else if let P::Editor(kind) = p {
                let point = self.context_point;
                let height = match kind {
                    crate::edit_menu::Menu::Archive(_, crate::edit_menu::Page::Main) => 544.,
                    crate::edit_menu::Menu::Body
                    | crate::edit_menu::Menu::Archive(_, crate::edit_menu::Page::Body) => 150.,
                    crate::edit_menu::Menu::Archive(_, crate::edit_menu::Page::Convert) => 176.,
                    crate::edit_menu::Menu::Archive(_, crate::edit_menu::Page::Formats(_)) => 225.,
                    crate::edit_menu::Menu::Frame(_) => 424.,
                    crate::edit_menu::Menu::Review => 202.,
                    crate::edit_menu::Menu::Saved(_) => 386.,
                    crate::edit_menu::Menu::Highlight => 320.,
                    crate::edit_menu::Menu::Convert => 176.,
                    crate::edit_menu::Menu::Formats(_) => 225.,
                    crate::edit_menu::Menu::Draft if !self.socket_tab() => 496.,
                    crate::edit_menu::Menu::Draft => 406.,
                    crate::edit_menu::Menu::Decoder(0) => 325.,
                    crate::edit_menu::Menu::Decoder(_) => 214.,
                    crate::edit_menu::Menu::DecoderConvert(_, None) => 160.,
                    crate::edit_menu::Menu::DecoderConvert(_, Some(_)) => 484.,
                };
                let menu_width = match kind {
                    crate::edit_menu::Menu::Frame(_) => 362.,
                    crate::edit_menu::Menu::DecoderConvert(_, Some(_)) => 480.,
                    _ => 346.,
                };
                layers = layers.push(
                    pin(menu)
                        .x(point.x.min((width - menu_width).max(0.)))
                        .y(point.y.min((self.height / self.zoom - height).max(0.))),
                );
            } else if let P::Draft(dialog) = p
                && let Some((x, y)) = self.tab_menu_position(dialog)
            {
                layers = layers.push(pin(menu).x(x).y(y));
            } else if p == P::TaskFilter {
                layers = layers.push(pin(menu).x(15).y(196));
            } else if p == P::TaskActions {
                layers = layers.push(pin(menu).x((width - 720.).clamp(250., 401.) - 218.).y(267));
            } else {
                layers = layers.push(container(menu).center(Fill));
            }
        }
        if self.projects.backup.running
            && (self.settings.store.backup.progress || self.projects.backup.exiting)
        {
            let progress = column![
                widgets::title("Automatic backup"),
                label("Backing up the project…"),
                hline(),
                label("Kibo will finish writing before it closes.")
            ]
            .spacing(10)
            .width(335);
            let panel = rounded_box(progress, WHITE).padding(16);
            layers = layers.push(container(opaque(panel)).center(Fill));
        }
        layers.into()
    }

    fn subnav(&self) -> View<'_> {
        paper(
            self.tab
                .pages()
                .iter()
                .enumerate()
                .fold(row![], |r, (i, name)| {
                    let msg = settings::route(self.tab, i).unwrap_or(M::Page(i));
                    if matches!(
                        (self.tab, i),
                        (Tab::Proxy, 4) | (Tab::Extensions, extensions::SETTINGS)
                    ) {
                        return r.push(
                            row![
                                bar(LINE, 1, 21),
                                control(
                                    row![glyph("\u{e713}", "⚙", 18.), label(*name)]
                                        .align_y(Center)
                                        .spacing(9),
                                    msg,
                                    CLEAR
                                )
                            ]
                            .height(36)
                            .align_y(Center),
                        );
                    }
                    let button = tab(*name, msg, self.page() == i);
                    if self.tab == Tab::Proxy && i == 0 {
                        r.push(proxy_badge(self, button, 69.))
                    } else {
                        r.push(button)
                    }
                })
                .wrap(),
            BG,
        )
        .width(Fill)
        .into()
    }

    fn dialog(&self, p: Popup) -> View<'_> {
        if let P::Intercept(kind) = p {
            return self.intercept_dialog(kind);
        }
        if p == P::SiteMenu {
            return self.site_menu();
        }
        if let P::Help(kind) = p {
            return self.help_view(kind);
        }
        if p == P::ChooseProject {
            return self.project_chooser();
        }
        if p == P::Report {
            return self.report_view();
        }
        if p == P::Exit {
            return self.exit_prompt();
        }
        let mut box_ = column![].spacing(7).width(380);
        let heading = match p {
            P::Extension(dialog) => return self.extensions.dialog(dialog),
            P::Archive(dialog) => return self.tools.archive.dialog(dialog),
            P::ReviewMenu(i)=>return self.tools.workspace.menu(i),
            P::ReviewSearch => return self.tools.workspace.search_dialog(),
            P::ReviewName => unreachable!("tab names are edited inline"),
            P::Draft(dialog) => return self.draft_dialog(dialog),
            P::Editor(menu) => return self.edit_menu(menu),
            P::Decoded => {
                let text = &self.drafts.decoded;
                let sample = &text[..text.floor_char_boundary(8192.min(text.len()))];
                return column![
                    title("Smart decode selection"), hline(),
                    container(scrollable(mono(sample).width(Fill)).height(125)).padding(8),
                    label(if text.len() == sample.len() { "The saved message is unchanged." } else { "Preview truncated. Copy includes the full result." }),
                    row![link("Decode again", M::DraftAction(crate::drafts::Event::PreviewDecode(false))), space().width(Fill),
                        btn("Close", M::Dismiss), primary("Copy", M::DraftAction(crate::drafts::Event::CopyDecoded))].spacing(8).align_y(Center)
                ].spacing(10).width(440).into();
            }
            P::DecoderHelp => return column![
                title("Decoder"),
                hline(),
                label("Enter or paste data in the top pane, filter codecs if needed, then pick a decode, encode, or hash operation."),
                label("27 reversible codecs: base64/url/32/32hex/58, ascii85, url, html, quoted-printable, unicode/hex escape, json string, ascii hex, hex, octal, decimal, binary, rot13, rot47, reverse, gzip, deflate, raw deflate, brotli, lz4, lzw."),
                label("17 hashes & checksums: MD2, MD5, SHA-1/224/256/384/512, SHA-512/224 & 256, SHA3-224/256/384/512, CRC32, Adler-32, FNV-1a-32/64."),
                label("Extras: jwt, unix timestamp, form urlencoded, url escapes, url double, base64 (no pad), unicode all, sql char, powershell b64, and URL/HTML partial & Unicode modes."),
                label("Smart decode detects gzip, deflate, url, unicode/hex escape, html, quoted-printable, base64, base32, binary, and hex one layer at a time."),
                row![space().width(Fill), primary("OK", M::Dismiss)]
            ].spacing(10).width(460).into(),
            P::Dock(dialog) => dialog.title(),
            P::About => "About Kibo",
            P::RenameProject => "Rename project",
            P::CopyProject => "Save copy",
            P::TaskFilter => {
                let mut menu = ["All tasks", "Reviewed", "Pending"]
                    .into_iter()
                    .enumerate()
                    .fold(column![].width(168), |menu, (i, name)| {
                        menu.push(
                            control(
                                label(name),
                                M::TaskFilter(i as u8),
                                if self.task_filter == i as u8 {
                                    SELECTED
                                } else {
                                    CLEAR
                                },
                            )
                            .width(Fill),
                        )
                    })
                    .push(hline());
                for (idx, facet) in ["Running", "Paused", "Finished", "Live tasks", "Scan tasks"]
                    .into_iter()
                    .enumerate()
                {
                    menu = menu.push(
                        container(
                            checkbox(self.task_facets[idx])
                                .label(facet)
                                .on_toggle(move |_| M::Task(TaskEvent::ToggleFacet(idx))),
                        )
                        .padding([3, 8]),
                    );
                }
                return menu.into();
            }
            P::TaskActions => {
                let mut menu = column![
                    control(
                        label("Task configuration"),
                        M::Toggle(P::Configuration),
                        CLEAR
                    )
                    .width(Fill),
                    control(label("Issues"), M::Page(2), CLEAR).width(Fill),
                    control(label("Event log"), M::Page(3), CLEAR).width(Fill),
                ]
                .width(188);
                let target = self
                    .action_task
                    .or(self.selected_task)
                    .and_then(|id| self.task_by_id(id));
                if let Some(task) = target {
                    menu = menu.push(hline());
                    if !task.finished {
                        menu = menu.push(
                            control(
                                label(if task.paused {
                                    "Resume task"
                                } else {
                                    "Pause task"
                                }),
                                M::Task(TaskEvent::TogglePause(task.id)),
                                CLEAR,
                            )
                            .width(Fill),
                        );
                    }
                    if self.is_task_detached(task.id) {
                        menu = menu
                            .push(
                                control(
                                    label("Bring window to front"),
                                    M::Task(TaskEvent::FocusDetached(task.id)),
                                    CLEAR,
                                )
                                .width(Fill),
                            )
                            .push(
                                control(
                                    label("Re-attach tab"),
                                    M::Task(TaskEvent::ReattachTask(task.id)),
                                    CLEAR,
                                )
                                .width(Fill),
                            );
                    } else {
                        menu = menu.push(
                            control(
                                label("Open in new window"),
                                M::Task(TaskEvent::Detach(task.id)),
                                CLEAR,
                            )
                            .width(Fill),
                        );
                    }
                    menu = menu
                        .push(
                            control(
                                label("Rename task"),
                                M::Task(TaskEvent::StartRename(task.id)),
                                CLEAR,
                            )
                            .width(Fill),
                        )
                        .push(
                            control(
                                label("Delete"),
                                M::Task(TaskEvent::Delete(task.id)),
                                CLEAR,
                            )
                            .width(Fill),
                        );
                }
                return menu.into();
            }
            P::HistoryNote(_) => "Add notes",
            P::Task => "New scan",
            P::Live => "New live task",
            P::Configuration => "Task configuration",
            P::RenameTask(_) => "Rename task",
            P::Browser => "Open browser",
            P::ShowInBrowser => "Open response in browser",
            P::OutOfScopePrompt => "Proxy history logging",
            P::Palette => return self.command_palette(),
            P::Intercept(_) | P::SiteMenu=>unreachable!(),
            P::Organizer(kind) => kind.title(),
            P::Frames(kind) => kind.title(),
            P::Filter if self.tab == Tab::Organizer => "Organizer filter",
            P::Filter if self.tab == Tab::Logger => "Logger view filter",
            P::Filter if self.tab == Tab::Target => "Site map filter",
            P::Filter if self.tab == Tab::Proxy => "HTTP history filter",
            P::Filter => "View filter",
            P::Project => "Project size",
            P::Export => "More",
            P::SaveItems(_) => "Save items",
            P::HistoryHelp if self.tab==Tab::Organizer => "Organizer",
            P::HistoryHelp => "HTTP history",
            P::CustomColumn => self.column_heading(),
            P::TableLayout => "Table layout",
            P::Logger => "About Logger",
            P::MessageOptions(_) => "Message editor",
            P::Message(true) => "Response",
            P::Message(false) => "Request",
            P::Help(_) | P::Menu(_) | P::ChooseProject | P::Exit | P::Report => {
                unreachable!()
            }
        };
        box_ = box_
            .push(row![
                title(heading),
                space().width(Fill),
                link("×", M::Dismiss)
            ])
            .push(hline());
        match p {
            P::Dock(dialog) => box_ = box_.push(self.dock_dialog(dialog)),
            P::Browser => {
                use kibo::proxy::{browser_installer, embedded_browser};
                use kibo::spider::cdp::ConnectionState;

                let home = embedded_browser::home_dir();
                let binary = embedded_browser::find_binary(&home);
                let driver = embedded_browser::find_driver(&home);
                let detected_line = match binary {
                    Some(ref p) => format!("Browser: {}", p.display()),
                    None => "Browser: not installed".to_string(),
                };
                let driver_line = match driver {
                    Some(ref p) => format!("Driver: {}", p.display()),
                    None => "Driver: not found".to_string(),
                };
                box_ = box_
                    .width(500)
                    .push(label(detected_line).size(12))
                    .push(label(driver_line).size(12))
                    .push(label(format!("Profile: {}", self.browser_profile_summary())).size(12));

                match &self.browser_install {
                    BrowserInstallPhase::Confirm { .. } => {
                        box_ = box_.push(
                            paper(
                                column![
                                    label("Kibo's browser is not installed. Download it now? The download is about 250 MB and is required only once.").size(13),
                                    row![
                                        space().width(Fill),
                                        btn("Cancel", M::DismissInstallBrowser),
                                        primary("Download", M::ConfirmInstallBrowser),
                                    ]
                                    .spacing(8)
                                    .align_y(Center),
                                ]
                                .spacing(8),
                                HEAD,
                            )
                            .padding(10),
                        );
                    }
                    BrowserInstallPhase::Downloading { step, fraction, .. } => {
                        box_ = box_.push(
                            paper(
                                column![
                                    label(step).size(13),
                                    progress_bar(0.0..=1.0, *fraction).girth(8),
                                    row![
                                        space().width(Fill),
                                        btn("Cancel", M::CancelInstallBrowser),
                                    ]
                                    .align_y(Center),
                                ]
                                .spacing(8),
                                HEAD,
                            )
                            .padding(10),
                        );
                    }
                    BrowserInstallPhase::Idle => {
                        if binary.is_none() && browser_installer::supported() {
                            box_ = box_.push(row![
                                primary("Download Kibo browser…", M::PromptInstallBrowser),
                            ]);
                        }
                    }
                }

                if let Some(err) = &self.last_browser_error {
                    box_ = box_.push(label(err).size(12).tone(SEVERITIES[0]));
                }

                for info in &self.os_browser_sessions {
                    let kind = info.profile_kind.label();
                    let state_text = if info.running {
                        "Running".to_string()
                    } else if let Some(code) = info.exit_code {
                        format!("Exited ({code})")
                    } else {
                        "Stopped".to_string()
                    };
                    let mut r = row![
                        label(format!(
                            "Process #{} · {state_text} · {kind} ({})",
                            info.session_id,
                            info.profile_dir.display()
                        ))
                        .size(12)
                        .width(Fill)
                    ]
                    .spacing(8)
                    .align_y(Center);
                    if info.running {
                        r = r.push(btn(
                            "Close browser",
                            M::CloseOsBrowserSession(info.session_id),
                        ));
                    }
                    box_ = box_.push(r);
                }

                let session_row = match (
                    self.browser_window.connection_state(),
                    self.browser_window.active_session_id(),
                ) {
                    (ConnectionState::Connected, Some(id)) => row![
                        label(format!("Session #{id} · Connected")).width(Fill),
                        btn("Close session", M::CloseBrowserSession),
                    ]
                    .spacing(8)
                    .align_y(Center),
                    _ => row![label("Session status: Closed").width(Fill)]
                        .spacing(8)
                        .align_y(Center),
                };
                box_ = box_.push(session_row);
                if let Some(last) = self.browser_window.notifications().last() {
                    box_ = box_.push(label(format!(
                        "Last event (#{}): {}",
                        last.session_id, last.method
                    )));
                }
                if self.settings.running_ports().next().is_none() {
                    box_ = box_.push(label(
                        "Start a listener in Proxy settings to launch the proxied browser or download the DER certificate.",
                    ));
                } else {
                    box_ = box_.push(label(
                        "Launch an isolated Chromium browser for a running listener. The local status page and certificate download open without waiting in Intercept.",
                    ));
                    for port in self.settings.running_ports() {
                        if let Some(url) = self.settings.listener_url(port) {
                            box_ = box_.push(
                                column![
                                    row![
                                        primary("Launch proxied browser", M::LaunchProxiedBrowser(port)),
                                        space().width(Fill),
                                        btn("Copy URL", M::Copy(url))
                                    ]
                                    .spacing(8)
                                    .align_y(Center),
                                    self.listener_web_links(port),
                                ]
                                .spacing(4),
                            );
                        }
                    }
                }
                box_ = box_.push(
                    row![
                        btn("Proxy settings", settings::Page::Proxy.open()),
                        btn("Browser settings", settings::Page::Browser.open()),
                    ]
                    .spacing(8),
                );
            }
            P::ShowInBrowser => {
                let url = self.show_in_browser_url.clone();
                let running_port = self.settings.running_ports().next();
                let mut actions = row![
                    btn("Copy URL", M::Copy(url.clone())),
                ]
                .spacing(8)
                .align_y(Center);
                if let Some(port) = running_port {
                    actions = actions.push(primary(
                        "Open in proxied browser",
                        M::LaunchProxiedUrl(port, url.clone()),
                    ));
                }
                actions = actions.push(space().width(Fill)).push(btn("Close", M::Dismiss));
                box_ = box_
                    .width(500)
                    .push(label(
                        "Open this URL in a browser configured to use Kibo's proxy. The proxy redirects to the original URL and serves the captured response for that one request.",
                    ))
                    .push(paper(mono(url).width(Fill), BG).padding(8))
                    .push(if running_port.is_none() {
                        Some(label("No proxy listener is running. Start a listener in Proxy settings before opening this URL.").size(12))
                    } else {
                        None
                    })
                    .push(actions);
            }
            P::OutOfScopePrompt => {
                box_ = box_
                    .width(460)
                    .push(label(
                        "You have added an item to the target scope. Should the Proxy stop sending out-of-scope items to the history or other Kibo tools?",
                    ))
                    .push(
                        checkbox(self.out_of_scope_remember)
                            .size(16)
                            .text_size(13.5)
                            .label("Always take the same action in future")
                            .on_toggle(|v| M::OutOfScopePrompt {
                                stop: None,
                                remember: Some(v),
                            }),
                    )
                    .push(
                        row![
                            space().width(Fill),
                            btn(
                                "No",
                                M::OutOfScopePrompt {
                                    stop: Some(false),
                                    remember: None,
                                },
                            ),
                            primary(
                                "Yes",
                                M::OutOfScopePrompt {
                                    stop: Some(true),
                                    remember: None,
                                },
                            ),
                        ]
                        .spacing(8)
                        .align_y(Center),
                    );
            }
            P::Task | P::Live | P::Configuration => {
                if p == P::Live {
                    let form = &self.live_task_form;
                    let kind_row = row![
                        label("Task type:"),
                        if !form.spec.passive_crawl {
                            primary("Live audit", M::Task(TaskEvent::LiveKind(false)))
                        } else {
                            btn("Live audit", M::Task(TaskEvent::LiveKind(false)))
                        },
                        if form.spec.passive_crawl {
                            primary("Live passive crawl", M::Task(TaskEvent::LiveKind(true)))
                        } else {
                            btn("Live passive crawl", M::Task(TaskEvent::LiveKind(true)))
                        },
                    ]
                    .spacing(8)
                    .align_y(Center);
                    let tools_row = row![
                        label("Tools:"),
                        checkbox(form.spec.proxy)
                            .label("Proxy")
                            .on_toggle(|on| M::Task(TaskEvent::LiveToolProxy(on))),
                        checkbox(form.spec.repeater)
                            .label("Repeater")
                            .on_toggle(|on| M::Task(TaskEvent::LiveToolRepeater(on))),
                        checkbox(form.spec.intruder)
                            .label("Intruder")
                            .on_toggle(|on| M::Task(TaskEvent::LiveToolIntruder(on))),
                    ]
                    .spacing(10)
                    .align_y(Center);
                    let scope_row = row![
                        label("Scope:"),
                        if form.scope_mode == 0 {
                            primary("Everything", M::Task(TaskEvent::LiveScope(0)))
                        } else {
                            btn("Everything", M::Task(TaskEvent::LiveScope(0)))
                        },
                        if form.scope_mode == 1 {
                            primary("Suite scope", M::Task(TaskEvent::LiveScope(1)))
                        } else {
                            btn("Suite scope", M::Task(TaskEvent::LiveScope(1)))
                        },
                        if form.scope_mode == 2 {
                            primary("Custom scope", M::Task(TaskEvent::LiveScope(2)))
                        } else {
                            btn("Custom scope", M::Task(TaskEvent::LiveScope(2)))
                        },
                    ]
                    .spacing(8)
                    .align_y(Center);
                    let pool_name = if form.spec.pool_name.is_empty() {
                        self.project
                            .resource_pools
                            .first()
                            .map_or("Default resource pool", |pool| pool.name.as_str())
                    } else {
                        form.spec.pool_name.as_str()
                    };
                    box_ = box_
                        .width(520)
                        .push(bold("Create live task"))
                        .push(field("Task title", &form.spec.title, |s| {
                            M::Task(TaskEvent::LiveTitle(s))
                        }))
                        .push(kind_row)
                        .push(tools_row)
                        .push(scope_row);
                    if form.scope_mode == 2 {
                        box_ = box_.push(field("Custom URL prefix", &form.custom_scope, |s| {
                            M::Task(TaskEvent::LiveCustomScope(s))
                        }));
                    }
                    let mut pool_row = row![label("Resource pool:")].spacing(8).align_y(Center);
                    if self.project.resource_pools.is_empty() {
                        pool_row = pool_row.push(label(pool_name).size(12));
                    } else {
                        for pool in &self.project.resource_pools {
                            let active = pool.name == pool_name;
                            let cap = self.pool_capacity(&pool.name);
                            let caption = format!("{} ({}/{} free)", pool.name, cap.available, cap.limit);
                            pool_row = pool_row.push(if active {
                                primary(caption, M::Task(TaskEvent::LivePool(pool.name.clone())))
                            } else {
                                btn(caption, M::Task(TaskEvent::LivePool(pool.name.clone())))
                            });
                        }
                    }
                    box_ = box_
                        .push(field("Configuration", &form.spec.configuration, |s| {
                            M::Task(TaskEvent::LiveConfig(s))
                        }))
                        .push(
                            checkbox(form.spec.dedupe)
                                .label("Ignore duplicate items based on URL and parameter names")
                                .on_toggle(|on| M::Task(TaskEvent::LiveDedupe(on))),
                        )
                        .push(pool_row);
                    if let Some(err) = &form.error {
                        box_ = box_.push(label(err).size(12).tone(SEVERITIES[0]));
                    }
                    box_ = box_
                        .push(primary("Create live task", M::Task(TaskEvent::CreateLiveTask)))
                        .push(hline());

                    let running = self.settings.running_ports().next().is_some();
                    let status = self
                        .settings
                        .intercept_listener_label(false)
                        .unwrap_or_else(|| "No proxy listeners running".into());
                    box_ = box_
                        .push(bold("Proxy listeners"))
                        .push(label(status))
                        .push(label(self.intercept_summary()))
                        .push(row![
                            primary("Open Intercept", M::Go(Tab::Proxy, 0)),
                            if running {
                                btn("Proxy settings", settings::Page::Proxy.open())
                            } else {
                                btn("Enable listeners", self.enable_listeners_message())
                            },
                        ].spacing(8))
                        .push(row![
                            label("History logging"),
                            self.logging_picker(),
                        ].align_y(Center).spacing(8))
                        .push(label(self.proxy_history_summary()))
                        .push(row![
                            link("HTTP history", M::Go(Tab::Proxy, 1)),
                            link("WebSockets history", M::Go(Tab::Proxy, 2)),
                        ].spacing(14))
                        .push(hline());
                }
                if p == P::Configuration {
                    if let Some(task) = self.active_selected_task() {
                        let session_line = task.session.summary_line();
                        box_ = box_
                            .width(520)
                            .push(bold(format!("Selected task: {}. {}", task.id, task.title)))
                            .push(label(format!(
                                "Configuration: {} · Scope: {}",
                                task.configuration,
                                if task.scope.is_empty() {
                                    "-"
                                } else {
                                    task.scope.as_str()
                                }
                            )))
                            .push(label(format!(
                                "Saved task config properties: {}",
                                task.config_properties.len()
                            )))
                            .push(label(format!("Session: {session_line}")).size(12))
                            .push(hline())
                            .push(bold("Session identity & offline status check"))
                            .push(row![
                                field("Profile label", &self.session_form.profile_label, |s| {
                                    M::Session(SessionEvent::ProfileLabel(s))
                                }),
                                field("Owner", &self.session_form.owner, |s| {
                                    M::Session(SessionEvent::Owner(s))
                                }),
                                btn("Attach profile", M::Session(SessionEvent::AssignProfile(task.id))),
                            ].spacing(8).align_y(Center))
                            .push(row![
                                field("Logged-in text", &self.session_form.logged_in_text, |s| {
                                    M::Session(SessionEvent::LoggedInText(s))
                                }),
                                field("Status", &self.session_form.status_input, |s| {
                                    M::Session(SessionEvent::StatusCode(s))
                                }).width(90),
                                field("Checked at (local time)", &self.session_form.checked_at, |s| {
                                    M::Session(SessionEvent::CheckedAt(s))
                                }),
                            ].spacing(8))
                            .push(field("Simulated response", &self.session_form.response_input, |s| {
                                M::Session(SessionEvent::ResponseBody(s))
                            }))
                            .push(field("Secrets to redact (one per line)", &self.session_form.secrets_input, |s| {
                                M::Session(SessionEvent::Secrets(s))
                            }).secure(true));
                        if let Some(err) = &self.session_form.error {
                            box_ = box_.push(label(err).size(12).tone(SEVERITIES[0]));
                        }
                        box_ = box_
                            .push(primary(
                                "Check simulated session",
                                M::Session(SessionEvent::RunSimulatedCheck(task.id)),
                            ))
                            .push(hline());
                    }
                }
                box_ = box_
                    .push(bold("Passive header review"))
                    .push(label(format!(
                        "{} saved exchanges. Review uses saved responses only.",
                        self.project.entries.len()
                    )))
                    .push(btn("Import traffic", M::File(F::Traffic)));
                if !self.project.entries.is_empty() && !self.paused {
                    box_ = box_.push(primary("Review headers", M::Review));
                }
                if self.paused {
                    box_ = box_.push(btn("Resume", M::Pause));
                }
                if p == P::Task {
                    use kibo::dashboard::new_scan_wizard::{ScanKind, WizardStep};
                    use kibo::dashboard::scan_config_panel::PRESETS;
                    use kibo::engine::rust_scanner::ScanMode;
                    let running = self.auto_scan.is_running();
                    let paused = self.auto_scan.is_paused();
                    let wizard = &self.scan_wizard.draft;
                    let steps = wizard.visible_steps();

                    let mut step_rail = column![].spacing(6).width(142);
                    for &s in steps {
                        let active = wizard.step == s;
                        step_rail = step_rail.push(
                            control(
                                label(s.label()),
                                M::Wizard(WizardEvent::Step(s)),
                                if active { SELECTED } else { CLEAR },
                            )
                            .width(Fill),
                        );
                    }

                    let mut detail_pane = column![].spacing(10).width(Fill);
                    match wizard.step {
                        WizardStep::ScanType => {
                            let mut kinds = row![].spacing(8);
                            for kind in ScanKind::ALL {
                                let active = wizard.chosen_kind == Some(kind);
                                kinds = kinds.push(if active {
                                    primary(kind.title(), M::Wizard(WizardEvent::ChooseKind(kind)))
                                } else {
                                    btn(kind.title(), M::Wizard(WizardEvent::ChooseKind(kind)))
                                });
                            }
                            detail_pane = detail_pane
                                .push(bold("Select scan type"))
                                .push(kinds);
                        }
                        WizardStep::ScanDetails => {
                            let proxy_cookies =
                                kibo::engine::rust_scanner::seed_cookie_jar_from_entries(
                                    &self.project.entries,
                                )
                                .len();
                            let cookie_line = if proxy_cookies > 0 {
                                format!(
                                    "Session: {proxy_cookies} real browser cookie(s) from Proxy/history will be sent."
                                )
                            } else {
                                "Session: no Proxy cookies captured yet (crawl runs unauthenticated)."
                                    .to_owned()
                            };
                            let mut modes = row![label("Engine mode:")].spacing(8).align_y(Center);
                            for mode in ScanMode::ALL {
                                let active = self.auto_scan.mode == mode;
                                modes = modes.push(if active {
                                    primary(mode.label(), M::ScanModeSelected(mode))
                                } else {
                                    btn(mode.label(), M::ScanModeSelected(mode))
                                });
                            }
                            detail_pane = detail_pane
                                .push(bold("URLs to scan"))
                                .push(label(cookie_line).size(12))
                                .push(field(
                                    "Target URL(s), one per line (https://...)",
                                    &self.auto_scan.seed_url,
                                    M::ScanSeedChanged,
                                ))
                                .push(modes)
                                .push(row![
                                    checkbox(wizard.isolated)
                                        .label("Isolated scan")
                                        .on_toggle(|on| M::Wizard(WizardEvent::Isolated(on))),
                                    checkbox(wizard.per_site)
                                        .label("Separate scan per URL")
                                        .on_toggle(|on| M::Wizard(WizardEvent::PerSite(on))),
                                ].spacing(12))
                                .push(field(
                                    "Optional external ZAP API URL (leave blank for built-in Rust)",
                                    &self.auto_scan.external_zap_url,
                                    M::ScanExternalUrlChanged,
                                ));
                        }
                        WizardStep::ApiDefinition => {
                            let api = &wizard.api_definition;
                            detail_pane = detail_pane
                                .push(bold("Upload OpenAPI, Swagger or WSDL definition"))
                                .push(row![
                                    primary("Choose local file…", M::Wizard(WizardEvent::PickApiFile)),
                                    btn("Clear definition", M::Wizard(WizardEvent::ClearApiDefinition)),
                                ].spacing(8))
                                .push(field(
                                    "Base URL override (https://...)",
                                    api.base_url(),
                                    |s| M::Wizard(WizardEvent::BaseUrlChanged(s)),
                                ))
                                .push(label(if api.status_summary().is_empty() {
                                    "No API definition loaded yet.".to_owned()
                                } else {
                                    api.status_summary()
                                }).size(12));
                        }
                        WizardStep::ApiDetails => {
                            let details = wizard.api_definition.details();
                            let count = details.map_or(0, |d| d.len());
                            detail_pane = detail_pane
                                .push(bold(format!("API endpoints ({count})")))
                                .push(field(
                                    "Filter endpoints",
                                    &self.scan_wizard.endpoint_search,
                                    |s| M::Wizard(WizardEvent::EndpointSearch(s)),
                                ));
                            let mut list = column![].spacing(4);
                            if let Some(d) = details {
                                for idx in d
                                    .filtered_rows(&self.scan_wizard.endpoint_search, None)
                                    .into_iter()
                                    .take(40)
                                {
                                    if let Some(ep) = d.endpoint(idx) {
                                        list = list.push(
                                            row![
                                                bold(&ep.method).width(64),
                                                mono(&ep.path).width(180),
                                                label(&ep.summary),
                                            ]
                                            .spacing(8),
                                        );
                                    }
                                }
                            } else {
                                list = list.push(label("Load a local OpenAPI or WSDL file first."));
                            }
                            detail_pane = detail_pane.push(scrollable(list).height(160));
                        }
                        WizardStep::ScanConfiguration => {
                            let panel = wizard.active_config_panel();
                            let mut preset_row = row![label("Preset:")].spacing(6).align_y(Center);
                            for (name, _) in PRESETS {
                                let active = panel.preset_name() == name;
                                preset_row = preset_row.push(if active {
                                    primary(name, M::Wizard(WizardEvent::SelectPreset(name.into())))
                                } else {
                                    btn(name, M::Wizard(WizardEvent::SelectPreset(name.into())))
                                });
                            }
                            let mut saved_row = row![label("Library:")].spacing(6).align_y(Center);
                            if self.scan_wizard.saved_presets.is_empty() {
                                saved_row = saved_row.push(label("No saved presets yet").size(12));
                            } else {
                                for name in self.scan_wizard.saved_presets.iter().take(6) {
                                    let active = self.scan_wizard.selected_preset.as_deref() == Some(name.as_str());
                                    saved_row = saved_row.push(if active {
                                        primary(name, M::Wizard(WizardEvent::LoadSavedPreset(name.clone())))
                                    } else {
                                        btn(name, M::Wizard(WizardEvent::LoadSavedPreset(name.clone())))
                                    });
                                }
                            }
                            detail_pane = detail_pane
                                .push(bold("Scan configuration (draft copy until confirmed)"))
                                .push(preset_row)
                                .push(row![
                                    field("Max depth", &panel.max_depth, |s| M::Wizard(WizardEvent::MaxDepth(s))),
                                    field("Max locations", &panel.max_locations, |s| M::Wizard(WizardEvent::MaxLocations(s))),
                                    field("Max requests", &panel.max_requests, |s| M::Wizard(WizardEvent::MaxRequests(s))),
                                ].spacing(8))
                                .push(row![
                                    field("Crawl timeout (s)", &panel.crawl[1], |s| M::Wizard(WizardEvent::CrawlTimeout(s))),
                                    field("Audit timeout (s)", &panel.audit[1], |s| M::Wizard(WizardEvent::AuditTimeout(s))),
                                ].spacing(8))
                                .push(saved_row)
                                .push(row![
                                    field("Preset name", &self.scan_wizard.preset_name_input, |s| {
                                        M::Wizard(WizardEvent::PresetNameInput(s))
                                    }),
                                    btn("Save preset", M::Wizard(WizardEvent::RequestSavePreset)),
                                ].spacing(8).align_y(Center));
                            if let Some(replace_target) = panel.pending_replace() {
                                detail_pane = detail_pane.push(
                                    row![
                                        label(format!("Replace \"{replace_target}\"?")).size(12),
                                        primary("Confirm replace", M::Wizard(WizardEvent::ConfirmReplacePreset)),
                                        btn("Cancel", M::Wizard(WizardEvent::CancelReplacePreset)),
                                    ]
                                    .spacing(8)
                                    .align_y(Center),
                                );
                            }
                        }
                        WizardStep::ApplicationLogin => {
                            detail_pane = detail_pane
                                .push(bold("Application login"))
                                .push(label(
                                    "Proxy session cookies captured from browser traffic are attached automatically to the crawl.",
                                ).size(12));
                        }
                        WizardStep::ResourcePool => {
                            let mut pools = row![label("Resource pool:")].spacing(8).align_y(Center);
                            for pool in &self.project.resource_pools {
                                let active = wizard.resource_pool_name == pool.name;
                                let cap = self.pool_capacity(&pool.name);
                                let caption = format!("{} ({}/{} free)", pool.name, cap.available, cap.limit);
                                pools = pools.push(if active {
                                    primary(caption, M::Wizard(WizardEvent::ResourcePool(pool.name.clone())))
                                } else {
                                    btn(caption, M::Wizard(WizardEvent::ResourcePool(pool.name.clone())))
                                });
                            }
                            detail_pane = detail_pane.push(bold("Resource pool")).push(pools);
                        }
                    }

                    box_ = box_
                        .width(680)
                        .push(hline())
                        .push(bold("New scan wizard"))
                        .push(row![step_rail, vline(), detail_pane].spacing(12));
                    if let Some(notice) = &self.scan_wizard.notice {
                        box_ = box_.push(label(notice).size(12));
                    }
                    if let Some(err) = self.scan_wizard.error.as_ref().or(self.auto_scan.error.as_ref()) {
                        box_ = box_.push(label(err).size(12).tone(SEVERITIES[0]));
                    }
                    if running {
                        box_ = box_.push(
                            row![
                                btn(
                                    if paused { "Resume scan" } else { "Pause scan" },
                                    M::TogglePauseAutoScan
                                ),
                                btn("Stop scan", M::CancelAutoScan),
                            ]
                            .spacing(8),
                        );
                    } else {
                        let cur_idx = steps.iter().position(|&s| s == wizard.step).unwrap_or(0);
                        let mut footer = row![btn("Cancel", M::Wizard(WizardEvent::Cancel))].spacing(8);
                        if cur_idx > 0 {
                            footer = footer.push(btn(
                                "← Previous",
                                M::Wizard(WizardEvent::Step(steps[cur_idx - 1])),
                            ));
                        }
                        if cur_idx + 1 < steps.len() {
                            footer = footer.push(btn(
                                "Next →",
                                M::Wizard(WizardEvent::Step(steps[cur_idx + 1])),
                            ));
                        }
                        footer = footer
                            .push(space().width(Fill))
                            .push(primary("Start scan", M::Wizard(WizardEvent::Confirm)));
                        box_ = box_.push(footer);
                    }
                }
            }
            P::Frames(kind) => {
                if kind == traffic::FrameDialog::Filter {
                    box_ = box_.width((self.width / self.zoom - 60.).clamp(380., 780.));
                }
                box_ = box_.push(self.frame_dialog(kind));
            }
            P::HistoryNote(i) => box_ = box_.push(self.history_note_dialog(i)),
            P::HistoryHelp if self.tab==Tab::Organizer => box_=box_.push(column![
                label("Items sent to the Organizer are saved with the project. Assign a status, add notes, or move an item to a collection."),
                label("Search checks the host, path, query, caption and notes. Use Filter settings to search the request and response."),
                row![space().width(Fill),primary("OK",M::Dismiss)]
            ].spacing(12)),
            P::HistoryHelp => box_=box_.push(column![
                label("Review captured proxy exchanges and imported traffic, newest first. Live proxy rows record full headers, cookies, queries, and payloads."),
                label("Quick search checks only URLs. Open Filter settings to search the full request and response. Turn the filter off to temporarily show every exchange."),
                label("IP, Edited and Listener port appear when recorded. Cookies lists names from Set-Cookie headers."),
                row![space().width(Fill),primary("OK",M::Dismiss)]
            ].spacing(12)),
            P::Logger => box_ = box_.push(self.logger_dialog()),
            P::CustomColumn =>box_=box_.width(625).push(self.column_form()),
            P::TableLayout => box_ = box_.width(484).push(self.table_layout()),
            P::SaveItems(base64) => {
                let count = self.traffic.xml_rows.len();
                box_ = box_.width(480).push(column![
                    label(format!("Save {count} HTTP history items in table order as items.xml.")),
                    checkbox(base64).label("Base64-encode requests and responses")
                        .on_toggle(|on| M::Toggle(P::SaveItems(on))),
                    label("Messages containing invalid XML characters always use Base64. The file may include sensitive data and is not encrypted."),
                    row![space().width(Fill), btn("Cancel", M::Dismiss), primary("Save…", M::File(F::HistoryXml(base64)))].spacing(8)
                ].spacing(12));
            }
            P::Export => {
                box_ = box_
                    .push(btn("Table layout", M::Toggle(P::TableLayout)))
                    .push(self.add_column_button())
                    .push(hline())
                    .push(bold("Export"))
                    .push(
                        row![
                            btn("Export filtered CSV", M::File(F::Csv)),
                            btn("Selected CSV", M::File(F::SelectedCsv)),
                        ]
                        .spacing(6),
                    );
                for (name, f) in [
                    ("Save selected XML", F::SelectedXml),
                    ("Save matching XML", F::Xml),
                    ("Export selected HAR", F::SelectedHar),
                    ("Export matching HAR", F::Har),
                ] {
                    let action = match f {
                        F::SelectedXml | F::Xml if self.tab == Tab::Proxy && self.page() == 1 =>
                            M::Traffic(traffic::Event::SaveXml { selected: matches!(f, F::SelectedXml) }),
                        _ => M::File(f),
                    };
                    box_ = box_.push(btn(name, action));
                }
                box_ = box_.push(label("Exports may include sensitive traffic."));
            }
            P::MessageOptions(response) => {
                let pane = if self.is_draft_pane(response) {
                    &self.drafts.pane
                } else {
                    &self.panes[usize::from(response)]
                };
                box_ = box_.push(if self.intercept_page() {
                    pane.intercept_settings(response)
                } else {
                    pane.settings(response)
                });
            }
            P::Organizer(kind) => box_ = box_.push(self.organizer_dialog(kind)),
            P::Filter => {
                box_ = box_
                    .width((self.width / self.zoom - 60.).clamp(380., if self.tab==Tab::Organizer {1160.}else{920.}))
                    .push(self.history_filter_dialog());
            }
            P::Message(_) => box_ = box_.push(self.traffic_dialog(p)),
            P::Project => box_ = box_.width(570).push(self.project_size()),
            P::RenameProject | P::CopyProject => {
                box_ = box_.width(430).push(self.project_options(p))
            }
            P::RenameTask(id) => {
                box_ = box_.width(400).push(
                    column![
                        text_input("Task name", &self.task_rename)
                            .id("rename-task")
                            .on_input(|s| M::Task(TaskEvent::RenameDraft(s)))
                            .on_submit(M::Task(TaskEvent::CommitRename(id)))
                            .padding(8),
                        row![
                            space().width(Fill),
                            btn("Cancel", M::Dismiss),
                            primary("Rename", M::Task(TaskEvent::CommitRename(id))),
                        ]
                        .spacing(8),
                    ]
                    .spacing(12),
                );
            }
            P::About => box_ = box_.width(560).push(self.about_project()),
            P::Help(_)
            | P::Extension(_)
            | P::Archive(_)
            | P::ReviewMenu(_) | P::ReviewName | P::ReviewSearch
            | P::Draft(_)
            | P::Decoded
            | P::DecoderHelp
            | P::Editor(_)
            | P::TaskFilter
            | P::Intercept(_)
            | P::SiteMenu
            | P::TaskActions

            | P::ChooseProject
            | P::Exit
            | P::Menu(_)
            | P::Palette
            | P::Report => unreachable!(),
        }
        box_.into()
    }

    fn dashboard(&self) -> View<'_> {
        let width = (self.width / self.zoom - 720.).clamp(250., 401.);
        let compact = width < 365.;
        let pause = if self.paused { "▶" } else { "Ⅱ" };
        let header_buttons = |size, toggle_msg: M| {
            row![
                control(
                    glyph(
                        if self.paused { "\u{e768}" } else { "\u{e769}" },
                        pause,
                        size
                    ),
                    toggle_msg,
                    CLEAR
                )
                .padding(0),
                control(
                    glyph("\u{e713}", "⚙", size),
                    M::Toggle(P::Configuration),
                    CLEAR
                )
                .padding(0),
                control(glyph("\u{e897}", "?", size), M::Go(Tab::Discover, 0), CLEAR).padding(0)
            ]
            .spacing(13)
            .align_y(Center)
        };
        let mut sidebar = column![
            row![
                title("Tasks"),
                space().width(Fill),
                primary(
                    if compact { "Scan" } else { "New scan" },
                    M::Toggle(P::Task)
                ),
                primary(
                    if compact { "Live" } else { "New live task" },
                    M::Toggle(P::Live)
                )
            ]
            .align_y(Center)
            .spacing(8),
            header_buttons(20., M::Pause),
            row![
                control(
                    row![
                        glyph("\u{e71c}", "▽", 17.),
                        label(["Filter", "Reviewed", "Pending"][self.task_filter as usize]),
                        glyph("\u{e70d}", "⌄", 11.)
                    ]
                    .align_y(Center)
                    .spacing(6),
                    M::Toggle(P::TaskFilter),
                    CLEAR
                )
                .padding(0),
                space().width(Fill),
                field("Search", &self.task_search, M::TaskSearch).width(if compact {
                    109
                } else {
                    155
                })
            ]
            .align_y(Center),
            space().height(1)
        ]
        .spacing(13);

        let selected_task = self.active_selected_task();
        let selected_id = selected_task.map(|t| t.id);
        let filtered: Vec<_> = self
            .tasks
            .iter()
            .filter(|t| self.task_matches_filter(t))
            .collect();

        if filtered.is_empty() {
            sidebar = sidebar.push(label("No matching tasks"));
        } else {
            let mut list_col = column![].spacing(13);
            let single_scroll = filtered.len() > 2;
            for task in filtered {
                let is_sel = selected_id == Some(task.id);
                let title_text = format!("{}. {}", task.id, task.title);
                let mut title_row = row![bold(title_text).width(Fill)].align_y(Center);
                if !task.finished {
                    let glyph_char = if task.paused { "\u{e768}" } else { "\u{e769}" };
                    let fallback = if task.paused { "▶" } else { "Ⅱ" };
                    title_row = title_row.push(
                        control(
                            container(glyph(glyph_char, fallback, 15.)).center(24),
                            M::Task(TaskEvent::TogglePause(task.id)),
                            CLEAR,
                        )
                        .padding(0),
                    );
                }
                title_row = title_row.push(
                    control(
                        container(label("\u{22ee}").size(16)).center(24),
                        M::Task(TaskEvent::OpenActions(task.id)),
                        CLEAR,
                    )
                    .padding(0),
                );

                let content = if task.passive_review {
                    let reviewed = self.project.header_audit.is_some();
                    let proxy_running = self.settings.running_ports().next().is_some();
                    let state_str = if task.paused {
                        "Paused"
                    } else if proxy_running {
                        "Live passive scanning (Proxy)"
                    } else if reviewed || task.requests > 0 {
                        "Reviewed"
                    } else if self.project.entries.is_empty() {
                        "Awaiting import"
                    } else {
                        "Ready for review"
                    };
                    let mut counts = [0usize; 4];
                    for issue in self.issues() {
                        if !issue.false_positive() {
                            counts[severity(&issue.severity)] += 1;
                        }
                    }
                    let mut badges = row![space().width(Fill), label("Issues")]
                        .spacing(9)
                        .align_y(Center);
                    for (n, c) in counts.into_iter().zip(SEVERITIES) {
                        badges = badges.push(
                            container(bold(n.to_string()).color(WHITE))
                                .center_x(if compact { 25 } else { 32 })
                                .center_y(18)
                                .style(move |theme| container::Style {
                                    background: Some(surface(theme, c).into()),
                                    border: iced::Border::default().rounded(10),
                                    ..Default::default()
                                }),
                        );
                    }
                    if task.session.is_configured() {
                        column![
                            title_row,
                            label(&task.configuration),
                            label(format!("Session: {}", task.session.summary_line())).size(11),
                            bar(LINE, Fill, 6),
                            label(state_str),
                            badges
                        ]
                        .spacing(if compact { 5 } else { 8 })
                    } else {
                        column![
                            title_row,
                            label(&task.configuration),
                            bar(LINE, Fill, 6),
                            label(state_str),
                            badges
                        ]
                        .spacing(if compact { 6 } else { 11 })
                    }
                } else if task.live_spec.is_some() {
                    let state_str = if task.paused { "Paused" } else { "Capturing" };
                    let subtitle = format!("{} · {}", task.configuration, task.scope);
                    let mut live_col = column![
                        title_row,
                        label(subtitle).size(12),
                        bar(LINE, Fill, 6),
                        row![
                            label(state_str),
                            space().width(Fill),
                            label(format!(
                                "{} req · {} issue(s)",
                                task.requests, task.issues_found
                            ))
                            .size(12),
                        ]
                        .align_y(Center),
                    ]
                    .spacing(if compact { 6 } else { 10 });
                    if task.session.is_configured() {
                        live_col = live_col.push(
                            label(format!("Session: {}", task.session.summary_line())).size(11),
                        );
                    }
                    live_col
                } else {
                    let is_active_auto =
                        self.auto_scan.task_id == Some(task.id) && self.auto_scan.is_running();
                    let phase_label = if task.error.is_some() {
                        "Failed"
                    } else if task.finished {
                        "Finished"
                    } else if task.paused {
                        "Paused"
                    } else if is_active_auto {
                        self.auto_scan
                            .progress
                            .as_ref()
                            .map_or("Running", |p| p.phase.label())
                    } else {
                        task.state().label()
                    };
                    let frac = f32::from(task.progress_percent) / 100.0;
                    let detail = task.error.as_deref().unwrap_or_else(|| {
                        if task.detail.is_empty() {
                            task.scope.as_str()
                        } else {
                            task.detail.as_str()
                        }
                    });
                    let mut meta_row = row![label(phase_label).size(12), space().width(Fill)]
                        .spacing(8)
                        .align_y(Center);
                    if self.auto_scan.task_id == Some(task.id) && self.auto_scan.is_running() {
                        meta_row = meta_row.push(btn("Stop", M::CancelAutoScan));
                    }
                    let gate_hint = (!task.finished && task.paused)
                        .then(|| {
                            self.scan_gate.indicator_for(
                                kibo::engine::scan_gate::task_key(task.id),
                                &task.title,
                                App::gate_clock_ms(),
                            )
                        })
                        .flatten();
                    let mut card_col = column![
                        title_row,
                        label(&task.configuration).size(12),
                        progress_bar(0.0..=1.0, frac).girth(6),
                        meta_row,
                        label(format!(
                            "{} URL(s) · {} finding(s) · {}",
                            task.locations, task.issues_found, detail
                        ))
                        .size(12),
                    ]
                    .spacing(6);
                    if let Some(hint) = gate_hint {
                        card_col = card_col.push(label(hint).size(11));
                    }
                    card_col
                };

                let item = control(
                    container(content)
                        .padding(if compact { 10 } else { 20 })
                        .width(Fill),
                    M::Task(TaskEvent::Select(task.id)),
                    if is_sel { SELECTED } else { CLEAR },
                )
                .padding(0)
                .width(Fill);

                let card_row = if task.passive_review {
                    row![
                        item,
                        bar(
                            if is_sel { ACCENT } else { LINE },
                            if is_sel { 6 } else { 0 },
                            Fill
                        )
                    ]
                    .height(167)
                } else {
                    row![
                        item,
                        bar(
                            if is_sel { ACCENT } else { LINE },
                            if is_sel { 6 } else { 0 },
                            Fill
                        )
                    ]
                };
                let tile = container(card_row).style(move |theme| container::Style {
                    background: Some(surface(theme, if is_sel { SELECTED } else { BG }).into()),
                    border: if is_sel {
                        iced::Border::default()
                    } else {
                        iced::Border {
                            color: surface(theme, LINE),
                            width: 1.0,
                            radius: 4.0.into(),
                        }
                    },
                    shadow: iced::Shadow {
                        blur_radius: 9.,
                        color: Color::BLACK.scale_alpha(0.18),
                        offset: iced::Vector::new(0., 1.),
                    },
                    ..Default::default()
                });
                if single_scroll {
                    list_col = list_col.push(tile);
                } else {
                    sidebar = sidebar.push(tile);
                }
            }
            if single_scroll {
                sidebar = sidebar.push(scrollable(list_col).height(Fill));
            }
        }

        let head_title = selected_task
            .map(|t| format!("{}. {}", t.id, t.title))
            .unwrap_or_else(|| "Tasks".to_owned());
        let head_pause_msg = selected_id
            .map(|id| M::Task(TaskEvent::TogglePause(id)))
            .unwrap_or(M::Pause);
        let head_paused = selected_task.map_or(self.paused, |t| t.paused);
        let head_pause_btn = control(
            glyph(
                if head_paused { "\u{e768}" } else { "\u{e769}" },
                if head_paused { "▶" } else { "Ⅱ" },
                16.,
            ),
            head_pause_msg,
            CLEAR,
        )
        .padding(0);
        let head = paper(
            column![
                container(
                    row![
                        label("◁"),
                        title(head_title),
                        space().width(Fill),
                        row![
                            head_pause_btn,
                            control(
                                glyph("\u{e713}", "⚙", 16.),
                                M::Toggle(P::Configuration),
                                CLEAR
                            )
                            .padding(0),
                            control(glyph("\u{e897}", "?", 16.), M::Go(Tab::Discover, 0), CLEAR)
                                .padding(0),
                        ]
                        .spacing(13)
                        .align_y(Center)
                    ]
                    .spacing(20)
                    .align_y(Center)
                )
                .center_y(if self.height < 700. { 46 } else { 66 }),
                space().height(if self.height < 700. { 0 } else { 12 }),
                self.subnav()
            ],
            BG,
        )
        .padding([0, 20])
        .width(Fill);
        let body = if let Some(sel) = selected_task.filter(|t| self.is_task_detached(t.id)) {
            self.detached_task_placeholder(sel)
        } else {
            match self.page() {
                1 => self.audit_items_view(selected_task),
                4 => self.history(),
                2 => self.findings_for(selected_task),
                3 => self.task_event_log(selected_task),
                5 => self.task_audit_log(selected_task),
                6 => self.live_crawl_view(selected_task),
                _ => self.task_summary(selected_task),
            }
        };
        row![
            container(sidebar).padding(15).width(width).height(Fill),
            vline(),
            column![head, hline(), body].width(Fill)
        ]
        .height(Fill)
        .into()
    }

    fn detached_task_placeholder<'a>(
        &'a self,
        task: &'a kibo::core::scan_task::DashboardTask,
    ) -> View<'a> {
        container(
            column![
                title("Task is in detached view").size(20),
                label(format!(
                    "Task {}. {} detail is open in another window.",
                    task.id, task.title
                )),
                row![
                    btn("Bring to front", M::Task(TaskEvent::FocusDetached(task.id))),
                    primary("Re-attach tab", M::Task(TaskEvent::ReattachTask(task.id))),
                ]
                .spacing(10),
            ]
            .spacing(12)
            .align_x(Center),
        )
        .center(Fill)
        .into()
    }

    pub(crate) fn detached_task_view<'a>(
        &'a self,
        win_id: window::Id,
        win: &'a DetachedTaskWindow,
    ) -> View<'a> {
        let Some(task) = self.task_by_id(win.task_id) else {
            return container(
                column![
                    bold("Task no longer exists"),
                    primary("Close window", M::Close(win_id)),
                ]
                .spacing(10)
                .align_x(Center),
            )
            .center(Fill)
            .into();
        };
        let mut header_row = row![
            btn("◁ Re-attach", M::Task(TaskEvent::Reattach(win_id))),
            bold(format!("{}.", task.id)),
            text_input("Task title", &win.title_draft)
                .on_input(move |s| M::Task(TaskEvent::InlineRename(task.id, s)))
                .padding(6)
                .width(260),
            label(task.state().label()).size(12),
            space().width(Fill),
        ]
        .spacing(10)
        .align_y(Center);
        if !task.finished {
            header_row = header_row.push(btn(
                if task.paused { "Resume" } else { "Pause" },
                M::Task(TaskEvent::TogglePause(task.id)),
            ));
        }
        let nav = [
            "Summary",
            "HTTP history",
            "Issues",
            "Event log",
            "Logger",
            "Audit log",
        ]
        .into_iter()
        .enumerate()
        .fold(row![].spacing(8), |r, (i, name)| {
            r.push(tab(
                name,
                M::Task(TaskEvent::DetachedPage(win_id, i)),
                win.page == i,
            ))
        });
        let head = paper(column![header_row, nav].spacing(10).padding([12, 20]), BG).width(Fill);
        let page = win.page;
        if matches!(page, 1 | 4)
            && self.tab == Tab::Dashboard
            && self.selected_task == Some(task.id)
            && self.page() == page
        {
            // The main pane document is valid only in this exact context.
            return column![head, hline(), self.history()].height(Fill).into();
        }
        let body = match page {
            1 | 4 => self.history_for_task(task, win),
            2 => self.findings_for(Some(task)),
            3 => self.task_event_log(Some(task)),
            5 => self.task_audit_log(Some(task)),
            _ => self.task_summary(Some(task)),
        }
        .map(move |message| match message {
            M::Page(p) => M::Task(TaskEvent::DetachedPage(win_id, p)),
            M::Search(q) => M::Task(TaskEvent::DetachedSearch(win_id, page, q)),
            M::ErrorsOnly(on) => M::Task(TaskEvent::DetachedErrors(win_id, on)),
            M::Traffic(traffic::Event::Finding(action)) => {
                M::Task(TaskEvent::DetachedFinding(win_id, action))
            }
            M::Traffic(traffic::Event::Select(index)) => {
                M::Task(TaskEvent::DetachedHistory(win_id, index))
            }
            M::Traffic(traffic::Event::Offset(offset)) => {
                M::Task(TaskEvent::DetachedOffset(win_id, offset))
            }
            M::Traffic(traffic::Event::Sort(field)) => {
                M::Task(TaskEvent::DetachedSort(win_id, field))
            }
            M::Traffic(traffic::Event::ShowIssue(id)) => M::Task(TaskEvent::DetachedFinding(
                win_id,
                traffic::issues::Action::Select(id),
            )),
            M::Dock(_) | M::Report(_) | M::Toggle(P::Configuration) => {
                M::Task(TaskEvent::DetachedDialog(win_id, Box::new(message)))
            }
            other => other,
        });
        column![head, hline(), body].height(Fill).into()
    }

    fn collect_task_events(
        &self,
        task: &kibo::core::scan_task::DashboardTask,
    ) -> Vec<(String, &'static str, String, String, Option<Activity>)> {
        let selected_site = self.site_for_task(Some(task));
        let q = self.task_query(task.id, 3).trim().to_lowercase();
        let errors_only = self.task_errors_only(task.id);
        let source = format!("Task {}", task.id);
        let mut rows = Vec::new();
        for event in task.site_events(selected_site.as_deref()) {
            let line = kibo::engine::scan_auth::redact_secrets(&event.line, &[]);
            let lower = line.to_lowercase();
            let is_err = lower.contains("error")
                || lower.contains("fail")
                || lower.contains("denied")
                || lower.contains("timeout");
            if (!errors_only || is_err) && (q.is_empty() || lower.contains(&q)) {
                rows.push((
                    event.local_label(),
                    if is_err { "Error" } else { "Info" },
                    source.clone(),
                    line,
                    None,
                ));
            }
        }
        if task.passive_review {
            let cleared = self
                .task_ui_state
                .get(&task.id)
                .and_then(|state| state.cleared_at);
            for (time, ev) in self.events.newest() {
                if cleared.is_some_and(|cutoff| time <= cutoff) {
                    continue;
                }
                let message = ev.to_string();
                let matches_site = selected_site.as_deref().is_none_or(|site| {
                    kibo::core::rule_progress::event_matches_site(&message, site)
                });
                if matches_site
                    && (!errors_only || ev.is_error())
                    && (q.is_empty() || message.to_lowercase().contains(&q))
                {
                    let stamp = chrono::DateTime::<chrono::Local>::from(time)
                        .format("%Y-%m-%d %H:%M:%S%.3f %:z")
                        .to_string();
                    rows.push((
                        stamp,
                        if ev.is_error() { "Error" } else { "Info" },
                        source.clone(),
                        message,
                        Some(ev),
                    ));
                }
            }
        }
        rows
    }

    fn task_event_log<'a>(
        &'a self,
        selected: Option<&'a kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        let Some(task) = selected else {
            return column![label("No events for this task"), label("No event selected")]
                .padding(12)
                .into();
        };
        let rows = self.collect_task_events(task);
        let selected_idx = self
            .task_ui_state
            .get(&task.id)
            .and_then(|state| state.selected_event.as_ref())
            .and_then(|(time, line)| rows.iter().position(|r| &r.0 == time && &r.3 == line))
            .or_else(|| (!rows.is_empty()).then_some(0));
        let mut list = column![].spacing(4);
        if rows.is_empty() {
            list = list.push(container(label("No events for this task")).padding(12));
        } else {
            for (idx, (time, kind, source, message, ev)) in rows.iter().enumerate() {
                let active = selected_idx == Some(idx);
                let mut content = row![];
                if !time.is_empty() {
                    content = content.push(mono(time.clone()));
                }
                content = content
                    .push(bold(*kind).size(12))
                    .push(label(source.clone()).size(12))
                    .push(label(message.clone()).width(Fill))
                    .spacing(12)
                    .align_y(Center);
                if let Some(activity) = *ev
                    && let Some(link_view) = self.capture_link(activity)
                {
                    content = content.push(link_view);
                }
                list = list.push(
                    control(
                        content,
                        M::Task(TaskEvent::SelectLogEvent(
                            task.id,
                            time.clone(),
                            message.clone(),
                        )),
                        if active { SELECTED } else { WHITE },
                    )
                    .width(Fill)
                    .padding([6, 8]),
                );
            }
        }
        let mut detail_col = column![bold("Event detail"), hline()].spacing(8);
        if let Some((time, kind, source, message, _)) = selected_idx.and_then(|i| rows.get(i)) {
            let mut meta = format!("Source: {source}   Type: {kind}");
            if !time.is_empty() {
                meta.push_str(&format!("   Time: {time}"));
            }
            detail_col = detail_col
                .push(label(meta).size(12))
                .push(scrollable(label(message.clone())));
        } else {
            detail_col = detail_col.push(label("No event selected"));
        }
        column![
            row![
                field("Search events", self.task_query(task.id, 3), M::Search),
                checkbox(self.task_errors_only(task.id))
                    .label("Errors only")
                    .on_toggle(M::ErrorsOnly),
                btn("Clear log", M::Task(TaskEvent::ClearTaskLog(task.id)))
            ]
            .spacing(12)
            .align_y(Center),
            container(scrollable(list)).height(iced::Length::FillPortion(2)),
            hline(),
            paper(detail_col.padding(12), WHITE)
                .width(Fill)
                .height(iced::Length::FillPortion(1))
        ]
        .spacing(12)
        .padding(18)
        .height(Fill)
        .into()
    }

    fn task_audit_log<'a>(
        &'a self,
        selected: Option<&'a kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        let Some(task) = selected else {
            return column![
                label("No audit log entries for this task"),
                label("No audit entry selected")
            ]
            .padding(12)
            .into();
        };
        let selected_site = self.site_for_task(selected);
        let q = self.task_query(task.id, 5).trim().to_lowercase();
        let rows: Vec<_> = self
            .issues()
            .enumerate()
            .filter(|(_, issue)| {
                task.matches_issue(issue, selected_site.as_deref())
                    && (q.is_empty()
                        || [
                            &issue.title,
                            &issue.host,
                            &issue.path,
                            &issue.source,
                            &issue.severity,
                            &issue.parameter,
                        ]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&q)))
            })
            .collect();
        let selected_idx = self
            .task_ui_state
            .get(&task.id)
            .and_then(|state| state.selected_audit_row)
            .and_then(|id| rows.iter().position(|(index, _)| *index == id))
            .or_else(|| (!rows.is_empty()).then_some(0));
        let mut list = column![].spacing(4);
        if rows.is_empty() {
            list = list.push(container(label("No audit log entries for this task")).padding(12));
        } else {
            for (idx, (id, issue)) in rows.iter().enumerate() {
                let active = selected_idx == Some(idx);
                let line = row![
                    container(traffic::issues::issue_badge(issue)).padding([2, 4]),
                    cell(&issue.title, 5, 20),
                    cell(&issue.host, 4, 20),
                    cell(&issue.path, 4, 20),
                    cell(&issue.source, 2, 20),
                ]
                .align_y(Center);
                list = list.push(
                    control(
                        line,
                        M::Task(TaskEvent::SelectAuditRow(task.id, *id)),
                        if active { SELECTED } else { WHITE },
                    )
                    .width(Fill)
                    .padding([6, 8]),
                );
            }
        }
        let mut detail_col = column![bold("Audit detail"), hline()].spacing(8);
        if let Some((_, issue)) = selected_idx.and_then(|i| rows.get(i)) {
            detail_col = detail_col
                .push(bold(&issue.title))
                .push(
                    label(format!(
                        "Severity: {}   Confidence: {}   Source: {}",
                        issue.severity, issue.confidence, issue.source
                    ))
                    .size(12),
                )
                .push(mono(format!("{}{}", issue.host, issue.path)));
            if !issue.detail.trim().is_empty() {
                detail_col = detail_col.push(scrollable(label(&issue.detail)));
            }
        } else {
            detail_col = detail_col.push(label("No audit entry selected"));
        }
        column![
            row![
                field("Search audit log", self.task_query(task.id, 5), M::Search),
                space().width(Fill),
                link("View issues", M::Page(2)),
            ]
            .spacing(12)
            .align_y(Center),
            header(&[("Issue", 5), ("Host", 4), ("Path", 4), ("Source", 2),]),
            container(scrollable(list)).height(iced::Length::FillPortion(2)),
            hline(),
            paper(detail_col.padding(12), WHITE)
                .width(Fill)
                .height(iced::Length::FillPortion(1))
        ]
        .spacing(12)
        .padding(18)
        .height(Fill)
        .into()
    }

    fn site_selector_bar<'a>(
        &'a self,
        id: u64,
        sites: &[kibo::core::site_progress::Site],
        selected_site: Option<&str>,
    ) -> View<'a> {
        let mut bar = row![if selected_site.is_none() {
            primary("All sites", M::Task(TaskEvent::SelectTaskSite(id, None)))
        } else {
            btn("All sites", M::Task(TaskEvent::SelectTaskSite(id, None)))
        }]
        .spacing(8)
        .align_y(Center);
        for st in sites {
            let origin = kibo::core::rule_progress::site(&st.site);
            let active = selected_site == Some(origin.as_str());
            let label_text = format!("{} ({})", st.host(), st.status.label());
            let target = Some(st.site.clone());
            bar = bar.push(if active {
                primary(label_text, M::Task(TaskEvent::SelectTaskSite(id, target)))
            } else {
                btn(label_text, M::Task(TaskEvent::SelectTaskSite(id, target)))
            });
        }
        bar.wrap().into()
    }

    fn audit_items_view<'a>(
        &'a self,
        selected: Option<&'a kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        let Some(task) = selected else {
            return self.history();
        };
        let sp = task.site_progress();
        let rp = task.rule_progress();
        if sp.is_empty() && !rp.known() {
            return self.history();
        }
        let selected_site = self.site_for_task(selected);
        let mut top = column![].spacing(8);
        if !sp.is_empty() {
            top = top.push(btn(
                "Import rule progress",
                M::Task(TaskEvent::ImportRuleProgress(task.id)),
            ));
        }
        if sp.several() {
            top = top.push(self.site_selector_bar(task.id, sp.all(), selected_site.as_deref()));
        }
        if rp.known() {
            let [total, done] = match selected_site.as_deref() {
                Some(site) => rp.site_totals(site),
                None => rp.totals(),
            };
            let mut items_row = row![
                bold("Rule progress:"),
                label(format!("{done} of {total} addresses complete")),
            ]
            .spacing(10)
            .align_y(Center);
            for addr in rp
                .addresses(0)
                .iter()
                .filter(|a| {
                    selected_site
                        .as_deref()
                        .is_none_or(|s| kibo::core::rule_progress::site(a) == s)
                })
                .take(4)
            {
                if let Some(count) = rp.count(addr) {
                    let waiting = rp.waiting(addr).len();
                    items_row =
                        items_row.push(label(format!("{}: {} ({} waiting)", addr, count, waiting)));
                }
            }
            top = top.push(items_row.wrap());
        }
        column![
            paper(top.padding([8, 16]), BG).width(Fill),
            hline(),
            self.history()
        ]
        .height(Fill)
        .into()
    }

    fn live_crawl_view<'a>(
        &'a self,
        selected: Option<&'a kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        use kibo::dashboard::crawl_graph::{Face, LatestModel};
        let mut header_bar = row![].spacing(8).align_y(Center);
        let graph = &self.crawl_graph;
        let waiting = self.page_image_gen != 0;
        let running = selected.is_some_and(|task| {
            !task.finished
                && !task.paused
                && (self.auto_scan.task_id == Some(task.id) && self.auto_scan.is_running())
        });
        let (empty_title, empty_hint) = if self.page_decode_failed {
            (
                "Preview unavailable",
                "The latest image could not be decoded. Activity is still available.",
            )
        } else if waiting {
            ("Preparing preview", "The page image is being processed.")
        } else if selected.is_some_and(|task| task.paused) {
            ("Crawl paused", "Resume this task to receive new frames.")
        } else if selected.is_some_and(|task| task.finished) {
            (
                "Crawl finished",
                "No browser image was recorded for this selection.",
            )
        } else if running {
            (
                "Waiting for browser preview",
                "Open Activity or the Event log to check progress.",
            )
        } else {
            (
                "Not currently crawling",
                "Select a running task or a recorded page.",
            )
        };
        let selected_site = self.site_for_task(selected);
        let sp = selected.map(|t| t.site_progress()).unwrap_or_default();
        if sp.several()
            && let Some(task) = selected
        {
            header_bar = header_bar.push(self.site_selector_bar(
                task.id,
                sp.all(),
                selected_site.as_deref(),
            ));
        }
        if self.crawl_graph.has_activity() {
            let active_face = graph.chosen_face().unwrap_or_else(|| graph.face());
            let face_btn = |name: &'static str, face: Face| {
                if active_face == face {
                    primary(name, M::Task(TaskEvent::ChooseGraphFace(face)))
                } else {
                    btn(name, M::Task(TaskEvent::ChooseGraphFace(face)))
                }
            };
            header_bar = header_bar
                .push(space().width(Fill))
                .push(face_btn("Browser", Face::Browser))
                .push(face_btn("Activity", Face::Activity));
        }

        let body: View<'a> = match graph.face() {
            Face::Browser => {
                let page = graph.current_page().expect("Browser face has a page");
                let chip_text = if self.page_decode_failed {
                    "Last image (update failed)"
                } else if graph.page_is_saved() {
                    "Saved"
                } else if selected.is_some_and(|task| task.paused) {
                    "Paused"
                } else if waiting {
                    "Updating"
                } else {
                    "Live"
                };
                let head = column![
                    row![
                        bold(page.display_title()).width(Fill),
                        label(page.browsers_label()),
                        paper(container(label(chip_text)).padding([2, 8]), BG),
                    ]
                    .spacing(10)
                    .align_y(Center),
                    paper(container(mono(&page.url)).padding([4, 8]), WHITE).width(Fill),
                ]
                .spacing(6);
                let picture: View<'a> = if let Some(handle) = &self.page_image_handle {
                    let viewer = image::Viewer::new(handle.clone())
                        .content_fit(iced::ContentFit::Contain)
                        .min_scale(1.0)
                        .max_scale(6.0)
                        .width(Fill)
                        .height(Fill);
                    // A new selection starts fitted, successive frames keep the user's zoom.
                    keyed::Column::new()
                        .push(graph.load_generation(), viewer)
                        .width(Fill)
                        .height(Fill)
                        .into()
                } else {
                    container(label("Preparing preview")).center(Fill).into()
                };
                card(
                    column![
                        head,
                        hline(),
                        picture,
                        label("Scroll to zoom, drag to pan").size(11),
                    ]
                    .spacing(8)
                    .height(Fill),
                )
                .height(Fill)
                .into()
            }
            Face::Activity => {
                let act = &self.crawl_graph.activity;
                let facts = column![
                    row![bold("Stage").width(90), label(&act.stage)],
                    row![bold("Session").width(90), label(&act.session)],
                    row![bold("Found").width(90), label(&act.found)],
                ]
                .spacing(6);
                let mut sites_col = column![bold("Sites"), hline()].spacing(6);
                if act.sites.is_empty() {
                    sites_col = sites_col.push(label("No crawled paths recorded yet."));
                } else {
                    for (host, paths) in &act.sites {
                        sites_col = sites_col.push(bold(host));
                        for p in paths.iter().take(20) {
                            sites_col = sites_col.push(label(format!("  {p}")));
                        }
                    }
                }
                let mut latest_col = column![
                    bold("Latest requests"),
                    hline(),
                    header(&[
                        (LatestModel::HEADERS[0], 1),
                        (LatestModel::HEADERS[1], 2),
                        (LatestModel::HEADERS[2], 1),
                        (LatestModel::HEADERS[3], 5),
                        (LatestModel::HEADERS[4], 1),
                        (LatestModel::HEADERS[5], 2),
                    ])
                ]
                .spacing(6);
                for idx in act.latest.filtered_rows("", None).into_iter().take(50) {
                    if let Some([num, time, method, addr, status, sess]) = act.latest.row(idx) {
                        latest_col = latest_col.push(row![
                            cell(num, 1, 20),
                            cell(time, 2, 20),
                            cell(method, 1, 20),
                            cell(addr, 5, 20),
                            cell(status, 1, 20),
                            cell(sess, 2, 20),
                        ]);
                    }
                }
                column![
                    card(facts),
                    row![
                        card(scrollable(sites_col).height(Fill)).width(Fill),
                        card(scrollable(latest_col).height(Fill))
                            .width(iced::Length::FillPortion(2)),
                    ]
                    .spacing(12)
                    .height(Fill),
                ]
                .spacing(12)
                .height(Fill)
                .into()
            }
            Face::Empty => card(
                container(
                    column![
                        title(empty_title).size(20),
                        label(empty_hint),
                        link("Event log", M::Page(3)),
                    ]
                    .spacing(8)
                    .align_x(Center),
                )
                .center(Fill),
            )
            .height(Fill)
            .into(),
        };

        let mut layout = column![].spacing(12).padding(16).height(Fill);
        if sp.several() || self.crawl_graph.has_activity() {
            layout = layout.push(header_bar);
        }
        layout.push(body).into()
    }

    fn task_summary<'a>(
        &'a self,
        selected: Option<&'a kibo::core::scan_task::DashboardTask>,
    ) -> View<'a> {
        if selected.is_none() {
            return container(label("No items to show")).center(Fill).into();
        }
        let compact = self.width / self.zoom < 1140. || self.workspace_height() < 700.;
        let gap = if compact { 10. } else { 20. };
        let selected_site = self.site_for_task(selected);
        let site_progress = selected.map(|t| t.site_progress()).unwrap_or_default();
        let rule_progress = selected.map(|t| t.rule_progress()).unwrap_or_default();
        let counts = selected
            .filter(|t| t.passive_review || selected_site.is_some() || site_progress.several())
            .map(|t| self.task_site_counts(t, site_progress.all()))
            .unwrap_or_default();
        let matching_issues: Vec<_> = self
            .issues()
            .enumerate()
            .filter(|(_, issue)| {
                selected.is_none_or(|t| t.matches_issue(issue, selected_site.as_deref()))
            })
            .collect();
        let mut recent = column![].spacing(9);
        let issue_count = matching_issues.len();
        if !matching_issues.is_empty() {
            recent = recent
                .push(row![
                    bold(if compact {
                        "Top issues"
                    } else {
                        "Most serious vulnerabilities found"
                    }),
                    space().width(Fill),
                    link("View all", M::Page(2))
                ])
                .push(hline())
                .push(header(&[("Issue type", 5), ("Host", 4), ("Source", 2)]));
            let mut issues = matching_issues;
            issues.sort_by_key(|(_, i)| {
                if i.false_positive() {
                    4
                } else {
                    severity(&i.severity)
                }
            });
            let rows = issues.into_iter().take(100).fold(column![], |r, (id, i)| {
                let line = row![
                    container(traffic::issues::issue_badge(i)).padding([2, 4]),
                    cell(&i.title, 5, 20),
                    cell(&i.host, 4, 20),
                    cell(&i.source, 2, 20)
                ]
                .align_y(Center);
                r.push(
                    mouse_area(
                        control(line, M::Traffic(traffic::Event::ShowIssue(id)), WHITE)
                            .padding(0)
                            .width(Fill),
                    )
                    .on_right_press(dock::actions(report::Selection::One(id))),
                )
            });
            recent = recent.push(scrollable(rows));
        } else {
            recent = recent
                .push(row![
                    bold("Recent exchanges"),
                    space().width(Fill),
                    link("View site map", M::Go(Tab::Target, 0))
                ])
                .push(hline())
                .push(header(&[
                    ("Host", 3),
                    ("Method", 2),
                    ("URL", 4),
                    ("Status code", 3),
                ]));
            let matching_entries: Vec<_> = self
                .project
                .entries
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, e)| {
                    selected.is_none_or(|t| t.matches_entry(e, selected_site.as_deref()))
                })
                .take(50)
                .collect();
            if matching_entries.is_empty() {
                recent = recent.push(
                    container(
                        column![
                            empty_art(),
                            title("No items to show").size(19),
                            link("Import traffic", M::File(F::Traffic))
                        ]
                        .align_x(Center)
                        .spacing(17),
                    )
                    .center(Fill),
                );
            } else {
                let rows = matching_entries.into_iter().fold(column![], |r, (i, e)| {
                    r.push(
                        control(
                            row![
                                cell(e.url.host_str().unwrap_or(""), 3, 21),
                                cell(&e.method, 2, 21),
                                cell(e.url.path(), 4, 21),
                                cell(e.status.to_string(), 3, 21)
                            ],
                            M::Traffic(traffic::Event::Open(i)),
                            CLEAR,
                        )
                        .width(Fill)
                        .padding(0),
                    )
                });
                recent = recent.push(scrollable(rows));
            }
        }
        let task_type = selected.map_or("Passive review", |t| match (t.passive_review, t.kind) {
            (true, _) => "Passive review",
            (false, kibo::core::scan_task::Type::LivePassive) => "Live audit",
            (false, kibo::core::scan_task::Type::LiveActive) => "Live crawl",
            (false, kibo::core::scan_task::Type::Audit) => "Crawl & active scan",
        });
        let task_source = selected.map_or("Local archives", |t| {
            if let Some(ref site) = selected_site {
                let _ = site;
            }
            if t.scope.is_empty() {
                "Local archives"
            } else {
                t.scope.as_str()
            }
        });
        let session_owner = selected.map_or_else(
            || "No login configured".to_owned(),
            |t| t.session.owner_display(),
        );
        let session_status = selected.map_or("Unconfigured", |t| t.session.status.label());
        let session_checked = selected
            .and_then(|t| t.session.checked_local())
            .unwrap_or_else(|| "-".to_owned());
        let mut config = column![
            row![
                bold("◁   Task configuration"),
                space().width(Fill),
                link(
                    if compact {
                        "View"
                    } else {
                        "View configuration"
                    },
                    M::Toggle(P::Configuration)
                )
            ],
            hline(),
            row![bold("Task type").width(110), label(task_type)],
            row![bold("Source").width(110), label(task_source)],
            row![bold("Session").width(110), label(session_owner)],
            row![bold("Session status").width(110), label(session_status)],
            row![bold("Last checked").width(110), label(session_checked)],
            bold("◷   Task progress"),
            hline()
        ]
        .spacing(if compact { 4 } else { 9 });
        let (req_count, loc_count, finding_count) = match (selected, selected_site.as_deref()) {
            (Some(_), Some(site)) => {
                let (site_reqs, _) = counts.get(site).copied().unwrap_or_default();
                let site_locs = site_progress
                    .all()
                    .iter()
                    .find(|s| kibo::core::rule_progress::site(&s.site) == site)
                    .map_or(0, |s| s.locations as usize);
                (site_reqs, site_locs, issue_count)
            }
            (Some(t), None) if !t.passive_review => {
                (t.requests as usize, t.locations as usize, t.issues_found)
            }
            (Some(_), None) => (
                counts.values().map(|(n, _)| n).sum(),
                counts.values().filter(|(n, _)| *n > 0).count(),
                issue_count,
            ),
            (None, _) => (0, 0, 0),
        };
        for (key, value) in [
            ("Requests", req_count),
            (
                if selected.is_some_and(|t| !t.passive_review) || selected_site.is_some() {
                    "Locations"
                } else {
                    "Origins"
                },
                loc_count,
            ),
            ("Findings", finding_count),
        ] {
            config = config.push(row![bold(key).width(110), label(value.to_string())]);
        }
        if rule_progress.known() {
            let [total, done] = match selected_site.as_deref() {
                Some(site) => rule_progress.site_totals(site),
                None => rule_progress.totals(),
            };
            config = config.push(row![
                bold("Rules").width(110),
                label(format!("{done} of {total} addresses"))
            ]);
        }
        if let Some(t) = selected
            && (!t.passive_review
                || self.project.resource_pools.len() > 1
                || self.resource_allocator.used_for(t.effective_pool_name()) > 0)
        {
            let pool_name = t.effective_pool_name();
            let cap = self.pool_capacity(pool_name);
            config = config.push(row![
                bold("Resource pool").width(110),
                label(format!(
                    "{pool_name} ({}/{} free)",
                    cap.available, cap.limit
                ))
            ]);
        }
        if let Some((entry, at)) = self.next_scheduled_run() {
            config = config.push(row![
                bold("Next schedule").width(110),
                label(format!("{} · {}", at.format("%Y-%m-%d %H:%M"), entry.task))
            ]);
        }
        let mut log = column![].spacing(4);
        if let Some(t) = selected {
            for event in t.site_events(selected_site.as_deref()).take(20) {
                let clean = kibo::engine::scan_auth::redact_secrets(&event.line, &[]);
                let stamp = event.local_label();
                log = log.push(label(format!("{stamp}  {clean}")));
            }
        }
        if let Some(task) = selected.filter(|t| t.passive_review) {
            let cleared = self
                .task_ui_state
                .get(&task.id)
                .and_then(|state| state.cleared_at);
            for (time, ev) in self
                .events
                .newest()
                .filter(|(time, ev)| {
                    cleared.is_none_or(|cutoff| *time > cutoff)
                        && selected_site.as_deref().is_none_or(|site| {
                            kibo::core::rule_progress::event_matches_site(&ev.to_string(), site)
                        })
                })
                .take(20)
            {
                let stamp =
                    chrono::DateTime::<chrono::Local>::from(time).format("%Y-%m-%d %H:%M:%S %:z");
                log = log.push(
                    row![
                        label(format!("{stamp}  {ev}")).width(Fill),
                        self.capture_link(ev)
                    ]
                    .spacing(6),
                );
            }
        }
        let right = column![
            card(scrollable(config)).height(if compact {
                207.
            } else {
                ((self.workspace_height() - 270.) * 0.445).clamp(232., 360.)
            }),
            card(
                column![
                    row![
                        bold("◷   Task log"),
                        space().width(Fill),
                        link("View all events", M::Page(3))
                    ],
                    hline(),
                    scrollable(log)
                ]
                .spacing(10)
            )
            .height(Fill)
        ]
        .spacing(gap)
        .width(Fill);
        let left_col: View<'a> = if let (Some(t), true) = (selected, site_progress.several()) {
            let mut sites_rows = column![
                row![
                    bold("Sites in this scan"),
                    space().width(Fill),
                    self.site_selector_bar(t.id, site_progress.all(), selected_site.as_deref()),
                ]
                .spacing(8)
                .align_y(Center),
                hline(),
                header(&[
                    ("Site", 4),
                    ("Status", 2),
                    ("Locations", 2),
                    ("Requests", 2),
                    ("Issues", 2),
                ])
            ]
            .spacing(6);
            for st in site_progress.all() {
                let origin = kibo::core::rule_progress::site(&st.site);
                let (req, iss) = counts.get(&origin).copied().unwrap_or_default();
                let is_sel = selected_site.as_deref() == Some(origin.as_str());
                let status_label = if st.skip_asked && !st.status.is_over() {
                    "Skipping"
                } else {
                    st.status.label()
                };
                let mut line = row![
                    control(
                        row![
                            cell(st.host().to_owned(), 4, 20),
                            cell(status_label, 2, 20),
                            cell(st.locations.to_string(), 2, 20),
                            cell(req.to_string(), 2, 20),
                            cell(iss.to_string(), 2, 20),
                        ]
                        .align_y(Center),
                        M::Task(TaskEvent::SelectTaskSite(t.id, Some(st.site.clone()))),
                        if is_sel { SELECTED } else { WHITE },
                    )
                    .padding(0)
                    .width(Fill),
                ]
                .spacing(6)
                .align_y(Center);
                if !t.finished && !st.status.is_over() && !st.skip_asked {
                    line = line.push(btn(
                        "Skip",
                        M::Task(TaskEvent::SkipSite(t.id, st.site.clone())),
                    ));
                }
                sites_rows = sites_rows.push(line);
            }
            column![card(sites_rows), card(recent).height(Fill)]
                .spacing(gap)
                .width(Fill)
                .height(Fill)
                .into()
        } else {
            card(recent).height(Fill).into()
        };
        row![left_col, right]
            .spacing(gap)
            .height(Fill)
            .padding(gap)
            .into()
    }
}

fn proxy_badge(app: &App, button: View<'static>, x: f32) -> View<'static> {
    let color = if app.intercept_waiting() {
        Color::from_rgb8(241, 98, 50)
    } else if app.awaiting_intercept_response() {
        Color::from_rgb8(44, 126, 201)
    } else {
        return button;
    };
    let marked = stack![
        button,
        pin(
            container(space().width(6).height(6)).style(move |_| container::Style {
                background: Some(color.into()),
                border: iced::Border::default().rounded(3),
                ..Default::default()
            })
        )
        .x(x)
        .y(7)
    ];
    tooltip(
        marked,
        paper(label(app.intercept_wait_details()), HEAD).padding(5),
        tooltip::Position::Bottom,
    )
    .delay(iced::time::Duration::from_millis(450))
    .into()
}
