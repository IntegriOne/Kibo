use super::*;
use Event as E;
use iced::widget::column;

fn impact() -> View<'static> {
    paper(
        row![
            glyph("\u{e9d9}", "◴", 17.),
            label("Total estimated system impact").width(196),
            bold("None"),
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

fn table_row<'a>(name: Option<impl text::IntoFragment<'a>>, narrow: bool) -> View<'a> {
    let heading = name.is_none();
    let fixed = |label_text, width, value: View<'a>| {
        let content = if heading {
            label(label_text).into()
        } else {
            value
        };
        container(content).center_y(26).width(width).padding([0, 7])
    };
    let tick = || container(checkbox(false).size(14)).center_x(Fill).into();
    let name = match name {
        Some(name) => label(name),
        None => label("Name"),
    };
    row![
        fixed("Loaded", 75, tick()),
        vline(),
        fixed(
            "Type",
            if narrow { 74 } else { 112 },
            label("Folder").into()
        ),
        vline(),
        container(name.wrapping(text::Wrapping::None))
            .padding([0, 7])
            .clip(true)
            .width(Fill)
            .center_y(26),
        vline(),
        fixed(
            "System impact",
            if narrow { 121 } else { 225 },
            muted("—").into()
        ),
        vline(),
        fixed("Auto-reload", 98, tick())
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
                label("Add extension folders for this session. Kibo does not run their code."),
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
                Detail::Output => framed(container(muted("No output.")).padding(10)),
                Detail::Errors => framed(container(muted("No errors.")).padding(10)),
            };
            let page = paper(
                column![
                    impact(),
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
            rows = rows.push(
                control(
                    table_row(Some(folder_name(path)), narrow),
                    send(E::Select(i)),
                    bg,
                )
                .width(Fill)
                .padding(0),
            );
        }
        if empty && !self.query.trim().is_empty() {
            rows = rows.push(container(muted("No matching extensions.")).padding(8));
        }
        framed(column![
            paper(table_row(None::<&str>, narrow), HEAD).width(Fill),
            hline(),
            scrollable(rows)
                .id("extension-list")
                .height(Fill)
                .width(Fill)
        ])
    }

    fn details(&self, item_width: u32) -> View<'_> {
        let loaded = row![
            unavailable("Extension loaded"),
            space().width(Fill),
            action("Resume", None).width(93),
            help(0),
        ]
        .align_y(Center)
        .spacing(9);
        let mut rows = column![].width(Fill);
        if let Some(i) = self.selected {
            let path = &self.folders[i];
            for (item, value) in [
                ("Name", folder_name(path)),
                ("Type", "Folder".into()),
                ("Folder", path.to_string_lossy()),
                ("Status", "Listed for this session only".into()),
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
        column![loaded, table].spacing(9).height(Fill).into()
    }
}
