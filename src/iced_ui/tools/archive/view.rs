use super::Event as E;
use super::*;
use iced::widget::column;

fn check<'a>(name: &'static str, value: bool, on_change: impl Fn(bool) -> E + 'a) -> View<'a> {
    checkbox(value)
        .label(name)
        .text_size(13)
        .on_toggle(move |v| send(on_change(v)))
        .into()
}

impl Archive {
    pub(crate) fn view(&self, zebra: bool, width: f32) -> View<'_> {
        let compact = width < 1050.;
        let actions = row![
            btn(
                "‹ Workspace",
                M::Tool(crate::tools::Event::Review(
                    crate::tools::intruder::Event::Results(false)
                ))
            ),
            title("Results"),
            space().width(Fill),
            label(format!("{} of {} rows", self.order.len(), self.len())),
            primary("Open results CSV", M::File(FileAction::Results)),
            tooltip(
                btn("Export CSV", M::File(FileAction::ExportResults)),
                paper(
                    label("Export all rows with comments. Payloads and cookies are omitted."),
                    HEAD
                )
                .padding(6),
                tooltip::Position::Bottom
            ),
            btn("Clear results", send(E::Open(Dialog::Clear)))
        ]
        .align_y(Center)
        .spacing(10);

        let summary = if self.filter == Filter::default() {
            "Showing all items".to_string()
        } else {
            let mut parts = Vec::new();
            if !self.filter.term.is_empty() {
                parts.push(format!(
                    "{} “{}”",
                    if self.filter.negative {
                        "Excluding"
                    } else {
                        "Matching"
                    },
                    self.filter.term
                ));
            }
            if !self.filter.classes.iter().all(|&v| v) {
                parts.push("Status codes".into());
            }
            if self.filter.with_status {
                parts.push("With HTTP status".into());
            }
            if self.filter.marked {
                parts.push("Highlighted".into());
            }
            if self.filter.notes {
                parts.push("With notes".into());
            }
            parts.join(", ")
        };
        let filter = control(
            row![
                glyph("\u{e71c}", "▽", 14.),
                label(format!("View filter: {summary}"))
                    .width(Fill)
                    .wrapping(text::Wrapping::None),
                label("⌄")
            ]
            .spacing(7)
            .align_y(Center)
            .clip(true),
            send(E::Open(Dialog::Filter)),
            HEAD,
        )
        .width(Fill);
        let tools = row![
            filter,
            field("HTTP status", &self.status, |s| send(E::Status(s))).width(108),
            check(
                if compact {
                    "Errors / timeouts"
                } else {
                    "Errors and timeouts only"
                },
                self.failed,
                E::Failed
            ),
            link("Reset", send(E::Reset)),
            btn("Columns", send(E::Open(Dialog::Columns)))
        ]
        .align_y(Center)
        .spacing(10);

        let mut header = row![].width(Fill);
        for (i, &(name, weight)) in HEADERS.iter().enumerate() {
            if !self.columns[i] {
                continue;
            }
            let sort = match self.sort {
                Some((c, desc)) if i == c => {
                    if desc {
                        " ▼"
                    } else {
                        " ▲"
                    }
                }
                _ => "",
            };
            let display = if compact {
                match i {
                    1 => "Status",
                    2 => "Time",
                    3 => "Received",
                    4 => "Completed",
                    _ => name,
                }
            } else {
                name
            };
            let item = control(
                label(format!("{display}{sort}"))
                    .size(13)
                    .wrapping(text::Wrapping::None),
                send(E::Sort(i)),
                HEAD,
            )
            .padding([5, 5])
            .width(Length::FillPortion(weight))
            .clip(true);
            header = header.push(item).push(vline());
        }
        let header = mouse_area(paper(header.height(27), HEAD))
            .on_right_press(send(E::Open(Dialog::Columns)));
        let mut rows = column![].width(Fill);
        for (n, &i) in self.displayed().iter().enumerate() {
            let mut line = row![].width(Fill);
            for (index, text) in self.values(i).into_iter().enumerate() {
                if self.columns[index] {
                    line = line
                        .push(cell(text, HEADERS[index].1, 22))
                        .push(space().width(1));
                }
            }
            let mark = self.annotations.get(&i).and_then(|v| v.mark);
            rows = rows.push(
                mouse_area(highlight::history_row(
                    line,
                    send(E::Select(i)),
                    mark,
                    self.selection.contains(&i),
                    zebra && n % 2 == 1,
                ))
                .on_right_press(send(E::RowMenu(i))),
            );
        }
        let table: View = if self.order.is_empty() {
            container(if self.len() == 0 {
                label("Open a results-table CSV to review saved metrics.")
            } else {
                label("No results match the current filters.")
            })
            .center(Fill)
            .into()
        } else {
            scrollable(rows).id(BODY).height(Fill).width(Fill).into()
        };

        let pages = self.order.len().div_ceil(PAGE).max(1);
        let mut footer = row![
            label("Times in ms   ·   Length in bytes").size(12),
            space().width(Fill)
        ]
        .align_y(Center)
        .spacing(12);
        if self.page > 0 {
            footer = footer
                .push(link("First", send(E::Page(0))))
                .push(btn("Previous", send(E::Page(self.page - 1))));
        }
        footer = footer.push(label(format!("Page {} of {pages}", self.page + 1)));
        if self.page + 1 < pages {
            footer = footer
                .push(btn("Next", send(E::Page(self.page + 1))))
                .push(link("Last", send(E::Page(pages - 1))));
        }
        let mut layout = column![
            actions,
            tools,
            column![header, hline(), table, hline()].height(Fill)
        ]
        .spacing(9);
        if let Some(i) = self.selected {
            let selected = self.annotations.get(&i);
            let mark = selected.and_then(|a| a.mark);
            let info = row![
                bold(if self.selection.len() > 1 {
                    format!("{} selected", self.selection.len())
                } else {
                    format!("Request {}", self.data.rows[i].number)
                }),
                space().width(Fill),
                highlight::choices(mark, |color| send(E::Mark(color))),
                btn("Edit comment", send(E::Open(Dialog::Note))),
                btn(
                    if self.selection.len() > 1 {
                        "Copy rows"
                    } else {
                        "Copy row"
                    },
                    send(E::Copy)
                )
            ]
            .spacing(10)
            .align_y(Center);
            let note = comment(&self.annotations, i);
            let caption = if note.is_empty() { "No comment" } else { note };
            layout = layout
                .push(info)
                .push(
                    row![
                        label("Comment").size(12),
                        label(caption).width(Fill).wrapping(text::Wrapping::None)
                    ]
                    .spacing(10)
                    .clip(true),
                )
                .push(hline());
        }
        layout
            .push(footer.height(29))
            .width(Fill)
            .height(Fill)
            .into()
    }

    pub(crate) fn dialog(&self, dialog: Dialog) -> View<'_> {
        match dialog {
            Dialog::CopyLimit => column![
                title("Selection too large"),
                label("The selected text exceeds 16 MiB. Select fewer rows before copying."),
                row![space().width(Fill), primary("OK", M::Dismiss)]
            ]
            .width(365)
            .spacing(10)
            .into(),
            Dialog::RowMenu => {
                let mark = self
                    .selected
                    .and_then(|id| self.annotations.get(&id))
                    .and_then(|v| v.mark);
                column![
                    bold(format!("Highlight   ·   {} selected", self.selection.len())),
                    highlight::choices(mark, |color| send(E::Mark(color))),
                    hline(),
                    control(label("Add comment"), send(E::Open(Dialog::Note)), CLEAR).width(Fill),
                    control(
                        row![
                            label("Copy"),
                            space().width(Fill),
                            label(crate::platform::shortcut("Ctrl+C"))
                        ],
                        send(E::Copy),
                        CLEAR
                    )
                    .width(Fill)
                ]
                .spacing(5)
                .width(326)
                .into()
            }
            Dialog::Columns => {
                let mut list = column![title("Results columns")].spacing(8);
                for (i, &(name, _)) in HEADERS.iter().enumerate() {
                    list = list.push(check(name, self.columns[i], move |v| E::Column(i, v)));
                }
                list.push(hline())
                    .push(row![
                        btn("Restore defaults", send(E::Defaults)),
                        space().width(Fill),
                        primary("Done", M::Dismiss)
                    ])
                    .width(280)
                    .into()
            }
            Dialog::Note => column![
                title(if self.selection.len() > 1 {
                    format!("Edit comment for {} rows", self.selection.len())
                } else {
                    "Edit comment".into()
                }),
                field("Comment", &self.note, |s| send(E::Comment(s)))
                    .id("metric-comment")
                    .on_submit(send(E::Apply)),
                label("Export CSV saves comments to a new file. Highlights stay in this session.")
                    .size(12),
                row![
                    space().width(Fill),
                    btn("Cancel", M::Dismiss),
                    primary("Save", send(E::Apply))
                ]
                .spacing(8)
            ]
            .width(420)
            .spacing(10)
            .into(),
            Dialog::Clear => column![
                title("Clear results?"),
                label(format!(
                    "Remove {} rows and all session annotations? The original CSV is unchanged.",
                    self.len()
                )),
                row![
                    space().width(Fill),
                    btn("Cancel", M::Dismiss),
                    primary("Clear results", send(E::Apply))
                ]
                .spacing(8)
            ]
            .width(380)
            .spacing(10)
            .into(),
            Dialog::Filter => {
                let f = &self.draft;
                let mut status = column![bold("Filter by status code")].spacing(6);
                for (i, name) in ["2xx", "3xx", "4xx", "5xx", "Other or missing"]
                    .into_iter()
                    .enumerate()
                {
                    status = status.push(check(name, f.classes[i], move |v| E::Class(i, v)));
                }
                let search = column![
                    bold("Filter by search term"),
                    field("Visible metrics and comments", &f.term, |v| send(
                        E::Search(v)
                    ))
                    .id("metric-search")
                    .on_submit(send(E::Apply)),
                    check("Regular expression", f.regex, E::Regex),
                    row![
                        check("Case sensitive", f.case, E::Case),
                        check("Negative search", f.negative, E::Negative)
                    ]
                    .spacing(12)
                ]
                .spacing(10)
                .width(273);
                let notes = column![
                    bold("Filter by annotation"),
                    check("Only with comments", f.notes, E::Notes),
                    check("Only highlighted", f.marked, E::Marked),
                    bold("Response"),
                    check("Only with HTTP status", f.with_status, E::WithStatus)
                ]
                .spacing(10);
                let mut layout = column![
                    title("View filter"),
                    hline(),
                    row![search, vline(), status.width(166), vline(), notes]
                        .spacing(17)
                        .height(155),
                    hline()
                ]
                .spacing(10);
                if f.pattern().is_err() {
                    layout = layout.push(
                        label("Invalid regular expression. Check your search term.")
                            .tone(iced::Color::from_rgb8(200, 62, 47)),
                    );
                }
                layout
                    .push(
                        row![
                            btn("Show all", send(E::ShowAll)),
                            btn("Hide all", send(E::HideAll)),
                            btn("Revert changes", send(E::Revert)),
                            space().width(Fill),
                            btn("Cancel", M::Dismiss),
                            primary("Apply", send(E::Apply))
                        ]
                        .spacing(7),
                    )
                    .width(710)
                    .into()
            }
        }
    }
}
