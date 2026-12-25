use super::*;
use Event as E;
use iced::widget::column;

fn impact(running: usize) -> View<'static> {
    let summary = if running == 0 {
        "None".to_owned()
    } else if running == 1 {
        "1 IPC extension running".to_owned()
    } else {
        format!("{running} IPC extensions running")
    };
    paper(
        row![
            glyph("\u{e9d9}", "◴", 17.),
            label("Total estimated system impact").width(196),
            bold(summary),
            container(space().height(10))
                .width(373)
                .style(|theme| container::Style {
                    background: Some(surface(theme, LINE).into()),
                    border: iced::border::rounded(5),
                    ..Default::default()
                }),
        ]
        .align_y(Center)
        .spacing(12),
        BG,
    )
    .center_y(48)
    .width(Fill)
    .padding([0, 15])
    .into()
}

struct RowData<'a> {
    loaded: bool,
    kind: &'a str,
    name: std::borrow::Cow<'a, str>,
    status: String,
    toggle_index: Option<usize>,
}

fn table_row<'a>(data: Option<RowData<'a>>, narrow: bool) -> View<'a> {
    let heading = data.is_none();
    let fixed = |label_text, width, value: View<'a>| {
        let content = if heading {
            label(label_text).into()
        } else {
            value
        };
        container(content).center_y(26).width(width).padding([0, 7])
    };
    let (loaded_cell, kind_cell, name_widget, impact_cell) = match data {
        Some(row) => {
            let mut cb = checkbox(row.loaded).size(14);
            if let Some(idx) = row.toggle_index {
                cb = cb.on_toggle(move |_| send(E::ToggleLoaded(idx)));
            }
            (
                container(cb).center_x(Fill).into(),
                label(row.kind).into(),
                label(row.name),
                if row.status == "—" {
                    muted("—").into()
                } else {
                    label(row.status).into()
                },
            )
        }
        None => (
            container(checkbox(false).size(14)).center_x(Fill).into(),
            label("Folder").into(),
            label("Name"),
            muted("—").into(),
        ),
    };
    let auto_tick = container(checkbox(false).size(14)).center_x(Fill).into();
    row![
        fixed("Loaded", 75, loaded_cell),
        vline(),
        fixed("Type", if narrow { 74 } else { 112 }, kind_cell),
        vline(),
        container(name_widget.wrapping(text::Wrapping::None))
            .padding([0, 7])
            .clip(true)
            .width(Fill)
            .center_y(26),
        vline(),
        fixed("System impact", if narrow { 121 } else { 225 }, impact_cell),
        vline(),
        fixed("Auto-reload", 98, auto_tick)
    ]
    .height(26)
    .into()
}

impl State {
    pub(super) fn installed(&self) -> View<'_> {
        responsive(|size| {
            let compact = size.height < 520.;
            let narrow = size.width < 940.;
            let controls = column![
                action("Add", Some(send(E::Add))),
                action("Remove", self.selected.map(|_| send(E::Remove))),
                action("Up", self.neighbour(true).map(|_| send(E::Move(true)))),
                action("Down", self.neighbour(false).map(|_| send(E::Move(false)))),
            ]
            .width(95)
            .spacing(6);
            let info = row![
                label("Add extension folders for this session. Folders with extension.json run via IPC."),
                space().width(Fill),
                field("Search", &self.query, |s| send(E::Search(s))).width(if narrow {
                    191
                } else {
                    264
                }),
            ]
            .align_y(Center)
            .spacing(10);
            let table = row![controls, self.folder_table(narrow)]
                .spacing(10)
                .height(if compact { 115 } else { 150 });
            let upper = column![
                row![title("Kibo extensions"), space().width(Fill), help(0)].align_y(Center),
                info,
                table,
            ]
            .spacing(if compact { 5 } else { 10 })
            .padding([if compact { 8 } else { 15 }, 15]);
            let tabs = [
                ("Details", Detail::Details),
                ("UI", Detail::Ui),
                ("Output", Detail::Output),
                ("Errors", Detail::Errors),
            ]
            .into_iter()
            .fold(row![space().width(15)], |r, (name, detail)| {
                let selected = detail == self.detail;
                r.push(
                    control(
                        column![
                            container(label(name)).center_y(33).padding([0, 14]),
                            container(space().height(3)).width(Fill).style(
                                move |theme: &iced::Theme| {
                                    container::background(if selected {
                                        theme.palette().text
                                    } else {
                                        CLEAR
                                    })
                                }
                            ),
                        ]
                        .width(Length::Shrink),
                        send(E::Detail(detail)),
                        CLEAR,
                    )
                    .padding(0),
                )
            });
            let bottom: View = match self.detail {
                Detail::Details => self.details(if narrow { 168 } else { 280 }),
                Detail::Ui => self.extension_ui(),
                Detail::Output => self.output_view(),
                Detail::Errors => self.errors_view(),
            };
            let page = paper(
                column![
                    impact(self.host.running_count()),
                    hline(),
                    upper,
                    hline(),
                    tabs,
                    hline(),
                    container(bottom)
                        .padding([if compact { 10 } else { 13 }, 15])
                        .height(Fill),
                ],
                BG,
            )
            .height(size.height.max(406.))
            .width(size.width.max(680.));
            if size.width < 680. || size.height < 406. {
                scrollable(page)
                    .direction(scrollable::Direction::Both {
                        vertical: Default::default(),
                        horizontal: Default::default(),
                    })
                    .width(Fill)
                    .height(Fill)
                    .into()
            } else {
                page.into()
            }
        })
        .into()
    }

    fn folder_table(&self, narrow: bool) -> View<'_> {
        let mut rows = column![].width(Fill);
        let mut empty = true;
        for (i, path) in self
            .folders
            .iter()
            .enumerate()
            .filter(|(i, _)| self.visible(*i))
        {
            empty = false;
            let bg = if self.selected == Some(i) {
                SELECTED
            } else {
                WHITE
            };
            let row_data = if let Some(inst) = self.host.get_by_folder(path) {
                RowData {
                    loaded: inst.status().is_running(),
                    kind: "IPC",
                    name: std::borrow::Cow::Borrowed(inst.manifest.name.as_str()),
                    status: inst.status().label(),
                    toggle_index: Some(i),
                }
            } else if ExtensionManifest::discover(path).is_some() {
                RowData {
                    loaded: false,
                    kind: "IPC",
                    name: folder_name(path),
                    status: if self.load_errors.contains_key(path) {
                        "Error".to_owned()
                    } else {
                        "Stopped".to_owned()
                    },
                    toggle_index: Some(i),
                }
            } else {
                RowData {
                    loaded: false,
                    kind: "Folder",
                    name: folder_name(path),
                    status: "—".to_owned(),
                    toggle_index: None,
                }
            };
            rows = rows.push(
                control(table_row(Some(row_data), narrow), send(E::Select(i)), bg)
                    .width(Fill)
                    .padding(0),
            );
        }
        if empty && !self.query.trim().is_empty() {
            rows = rows.push(container(muted("No matching extensions.")).padding(8));
        }
        framed(column![
            paper(table_row(None, narrow), HEAD).width(Fill),
            hline(),
            scrollable(rows)
                .id("extension-list")
                .height(Fill)
                .width(Fill)
        ])
    }

    fn details(&self, item_width: u32) -> View<'_> {
        let selected_idx = self.selected;
        let selected_path = selected_idx.and_then(|i| self.folders.get(i));
        let is_ipc = selected_path.is_some_and(|p| {
            self.host.get_by_folder(p).is_some() || ExtensionManifest::discover(p).is_some()
        });
        let loaded_row = if let (Some(i), true) = (selected_idx, is_ipc) {
            let running = selected_path
                .and_then(|p| self.host.get_by_folder(p))
                .is_some_and(|inst| inst.status().is_running());
            row![
                checkbox(running)
                    .label("Extension loaded")
                    .size(14)
                    .on_toggle(move |_| send(E::ToggleLoaded(i))),
                space().width(Fill),
                action("Scan history", running.then(|| send(E::ScanHistory(i)))).width(110),
                action("Restart", Some(send(E::Restart(i)))).width(93),
                help(0),
            ]
            .align_y(Center)
            .spacing(9)
        } else {
            row![
                unavailable("Extension loaded"),
                space().width(Fill),
                action("Resume", None).width(93),
                help(0),
            ]
            .align_y(Center)
            .spacing(9)
        };

        let mut rows = column![].width(Fill);
        if let Some(path) = selected_path {
            if let Some(inst) = self.host.get_by_folder(path) {
                let cmd = if inst.manifest.args.is_empty() {
                    inst.manifest.command.clone()
                } else {
                    format!("{} {}", inst.manifest.command, inst.manifest.args.join(" "))
                };
                let (drop_out, drop_in) = inst.dropped_counts();
                for (item, value) in [
                    ("Name", inst.manifest.name.clone()),
                    ("ID", inst.manifest.id.clone()),
                    ("Version", inst.manifest.version.clone()),
                    ("Type", "IPC (Out-of-process)".to_owned()),
                    ("Command", cmd),
                    ("Permissions", inst.manifest.permission_summary()),
                    ("Status", inst.status().label()),
                    (
                        "Loaded",
                        if inst.status().is_running() {
                            "Yes".to_owned()
                        } else {
                            "No".to_owned()
                        },
                    ),
                    (
                        "Backpressure drops",
                        format!("outbound: {drop_out}, inbound: {drop_in}"),
                    ),
                    ("Folder", path.to_string_lossy().into_owned()),
                ] {
                    rows = rows
                        .push(row![
                            container(label(item)).padding([4, 7]).width(item_width),
                            container(label(value).wrapping(text::Wrapping::WordOrGlyph))
                                .padding([4, 7])
                                .width(Fill)
                        ])
                        .push(hline());
                }
            } else {
                let status_text = if let Some(err) = self.load_errors.get(path) {
                    format!("Load error: {err}")
                } else if ExtensionManifest::discover(path).is_some() {
                    "Stopped (IPC manifest detected)".to_owned()
                } else {
                    "Listed for this session only".to_owned()
                };
                let kind_text = if ExtensionManifest::discover(path).is_some() {
                    "IPC"
                } else {
                    "Folder"
                };
                for (item, value) in [
                    ("Name", folder_name(path)),
                    ("Type", kind_text.into()),
                    ("Folder", path.to_string_lossy()),
                    ("Status", status_text.into()),
                    ("Loaded", "No".into()),
                    ("System impact", "None".into()),
                    ("Auto-reload", "Off".into()),
                ] {
                    rows = rows
                        .push(row![
                            container(label(item)).padding([4, 7]).width(item_width),
                            container(label(value).wrapping(text::Wrapping::WordOrGlyph))
                                .padding([4, 7])
                                .width(Fill)
                        ])
                        .push(hline());
                }
            }
        }
        let table = framed(column![
            paper(
                row![
                    container(label("Item"))
                        .width(item_width)
                        .center_y(26)
                        .padding([0, 7]),
                    vline(),
                    container(label("Detail")).center_y(26).padding([0, 7])
                ]
                .height(26),
                HEAD
            )
            .width(Fill),
            hline(),
            scrollable(rows).height(Fill).width(Fill),
        ]);
        column![loaded_row, table].spacing(9).height(Fill).into()
    }

    pub(crate) fn top_level_tabs(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for path in &self.folders {
            let Some(inst) = self.host.get_by_folder(path) else {
                continue;
            };
            let has_ui = inst
                .manifest
                .has_permission(kibo::extensions::ipc::Permission::UiTab)
                || !inst.surfaces.is_empty();
            if has_ui {
                out.push((inst.manifest.id.clone(), inst.manifest.name.clone()));
            }
        }
        out
    }

    pub(crate) fn extension_tab_label(&self, ext_id: &str) -> Option<&str> {
        self.folders.iter().find_map(|path| {
            let inst = self.host.get_by_folder(path)?;
            (inst.manifest.id == ext_id).then_some(inst.manifest.name.as_str())
        })
    }

    pub(crate) fn extension_tab_view(&self, ext_id: &str) -> View<'_> {
        let Some(idx) = self.folders.iter().position(|path| {
            self.host
                .get_by_folder(path)
                .is_some_and(|inst| inst.manifest.id == ext_id)
        }) else {
            return framed(
                container(muted("Extension is no longer loaded.")).padding(10),
            );
        };
        self.extension_ui_for(idx)
    }

    fn extension_ui(&self) -> View<'_> {
        let Some(idx) = self.selected else {
            return framed(container(muted("Select an IPC extension to view its UI.")).padding(10));
        };
        self.extension_ui_for(idx)
    }

    fn extension_ui_for(&self, idx: usize) -> View<'_> {
        let Some(path) = self.folders.get(idx) else {
            return framed(container(muted("Select an IPC extension to view its UI.")).padding(10));
        };
        let Some(inst) = self.host.get_by_folder(path) else {
            let has_manifest = ExtensionManifest::discover(path).is_some();
            if has_manifest {
                let err_hint = self
                    .load_errors
                    .get(path)
                    .map(|e| format!("Last error: {e}"))
                    .unwrap_or_else(|| "Extension is stopped.".to_owned());
                return framed(
                    container(
                        column![
                            label(err_hint),
                            row![
                                primary("Start extension", send(E::ToggleLoaded(idx))),
                                btn("View Errors", send(E::Detail(Detail::Errors))),
                            ]
                            .spacing(8),
                        ]
                        .spacing(8),
                    )
                    .padding(12),
                );
            }
            return framed(
                container(muted(
                    "No active UI surface. Load an extension folder containing extension.json.",
                ))
                .padding(10),
            );
        };

        let status = inst.status();
        let is_running = status.is_running();
        let toolbar = paper(
            row![
                bold(inst.manifest.name.as_str()).size(12),
                muted(format!("({})", status.label())).size(12),
                space().width(Fill),
                action("Scan history", is_running.then(|| send(E::ScanHistory(idx)))).width(105),
                action("Restart", Some(send(E::Restart(idx)))).width(78),
                action(
                    if is_running { "Unload" } else { "Start" },
                    Some(send(E::ToggleLoaded(idx))),
                )
                .width(72),
            ]
            .spacing(6)
            .align_y(Center),
            HEAD,
        )
        .padding([4, 8])
        .width(Fill);

        let mut layout = column![toolbar, hline()].width(Fill).height(Fill);

        if let kibo::extensions::ipc::ExtensionStatus::Crashed(reason) = &status {
            let banner = container(
                row![
                    bold(format!("Extension crashed ({reason}).")).size(12),
                    space().width(Fill),
                    btn("View Errors", send(E::Detail(Detail::Errors))),
                    primary("Restart", send(E::Restart(idx))),
                ]
                .spacing(8)
                .align_y(Center),
            )
            .padding([6, 10])
            .width(Fill)
            .style(|_| container::Style {
                background: Some(Color::from_rgba8(218, 54, 51, 0.14).into()),
                border: iced::Border {
                    color: Color::from_rgba8(218, 54, 51, 0.5),
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..Default::default()
            });
            layout = layout.push(banner).push(hline());
        }

        let body: View = if let Some(surface) = inst
            .surfaces
            .get("main")
            .or_else(|| inst.surfaces.values().next())
        {
            container(renderer::render_surface(
                &inst.manifest.id,
                &surface.surface_id,
                &surface.root,
            ))
            .padding(10)
            .width(Fill)
            .height(Fill)
            .into()
        } else {
            container(muted(
                "Extension is running but has not called ui.render yet.",
            ))
            .padding(10)
            .into()
        };

        framed(layout.push(body))
    }

    fn output_view(&self) -> View<'_> {
        let selected_idx = self.selected;
        let text_out = selected_idx
            .and_then(|i| self.folders.get(i))
            .and_then(|p| self.host.get_by_folder(p))
            .map(|inst| inst.output_text())
            .unwrap_or_default();
        if text_out.is_empty() {
            framed(container(muted("No output.")).padding(10))
        } else {
            let bar = paper(
                row![
                    muted("Extension stdout / log.output").size(12),
                    space().width(Fill),
                    action("Clear", selected_idx.map(|i| send(E::ClearOutput(i)))).width(68),
                ]
                .align_y(Center),
                HEAD,
            )
            .padding([4, 8])
            .width(Fill);
            framed(column![
                bar,
                hline(),
                scrollable(
                    container(mono(text_out).size(12).wrapping(text::Wrapping::WordOrGlyph))
                        .padding(10)
                        .width(Fill),
                )
                .height(Fill)
                .width(Fill),
            ])
        }
    }

    fn errors_view(&self) -> View<'_> {
        let selected_idx = self.selected;
        let selected_path = selected_idx.and_then(|i| self.folders.get(i));
        let mut combined = selected_path
            .and_then(|p| self.host.get_by_folder(p))
            .map(|inst| inst.errors_text())
            .unwrap_or_default();
        if let Some(load_err) = selected_path.and_then(|p| self.load_errors.get(p)) {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(load_err);
        }
        if combined.is_empty() {
            framed(container(muted("No errors.")).padding(10))
        } else {
            let bar = paper(
                row![
                    muted("Extension stderr / host diagnostics").size(12),
                    space().width(Fill),
                    action("Clear", selected_idx.map(|i| send(E::ClearErrors(i)))).width(68),
                ]
                .align_y(Center),
                HEAD,
            )
            .padding([4, 8])
            .width(Fill);
            framed(column![
                bar,
                hline(),
                scrollable(
                    container(mono(combined).size(12).wrapping(text::Wrapping::WordOrGlyph))
                        .padding(10)
                        .width(Fill),
                )
                .height(Fill)
                .width(Fill),
            ])
        }
    }
}
