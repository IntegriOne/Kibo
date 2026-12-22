use super::*;
use crate::widgets::*;
use iced::{
    Center, Fill,
    widget::{column, *},
};

fn send(event: E) -> M {
    M::Report(event)
}
fn findings(count: usize) -> String {
    if count == 1 {
        "1 finding".into()
    } else {
        format!("{count} findings")
    }
}
fn check(name: &'static str, on: bool, f: impl Fn(bool) -> E + 'static) -> View<'static> {
    checkbox(on)
        .label(name)
        .size(16)
        .text_size(14)
        .on_toggle(move |v| send(f(v)))
        .into()
}
fn disabled(name: &'static str) -> View<'static> {
    paper(
        label(name).tone(iced::Color::from_rgb8(130, 130, 130)),
        HEAD,
    )
    .padding([6, 12])
    .into()
}
impl Wizard {
    fn format(&self) -> View<'_> {
        let o = &self.plan.options;
        let radio = |name: &'static str, v| {
            radio(name, v, Some(o.html), |html| send(E::Html(html)))
                .size(16)
                .text_size(14)
        };
        let mut base = checkbox(o.base64)
            .size(16)
            .text_size(14)
            .label("Base64-encode requests and responses");
        if !o.html {
            base = base.on_toggle(|v| send(E::Base64(v)));
        }
        column![
            radio("Generate report (HTML)", true),
            radio("Export issue data (XML)", false),
            container(base).padding(iced::Padding::ZERO.left(26)),
            space().height(6),
            row![
                btn("Export SARIF 2.1.0…", send(E::ExportSarif)),
                btn("Export Markdown…", send(E::ExportMarkdown)),
            ]
            .spacing(8),
            space().height(8),
            label(format!(
                "{} selected for review",
                findings(self.issues.len())
            ))
            .size(13)
        ]
        .spacing(10)
        .into()
    }
    fn details(&self) -> View<'_> {
        let o = &self.plan.options;
        let mut fields = column![].spacing(10);
        for (name, key, on) in [
            ("Issue background", Section::Background, o.background),
            (
                "Remediation background",
                Section::Remediation,
                o.remediation,
            ),
            ("References", Section::References, o.references),
            ("Issue detail (where applicable)", Section::Detail, o.detail),
            (
                "Remediation detail (where applicable)",
                Section::RemediationDetail,
                self.plan.remediation_detail,
            ),
            (
                "Vulnerability classifications (where applicable)",
                Section::Classes,
                o.classifications,
            ),
        ] {
            fields = fields.push(check(name, on, move |v| E::Detail(key, v)));
        }
        fields.into()
    }
    fn message_options(&self, i: usize) -> View<'_> {
        let o = &self.plan.options;
        let mode = if i == 0 { o.requests } else { o.responses };
        let (heading, none) = if i == 0 {
            ("HTTP requests", "Do not include requests")
        } else {
            ("HTTP responses", "Do not include responses")
        };
        let count = self
            .issues
            .iter()
            .filter(|x| x.attachment(i == 1).is_some())
            .count();
        let mut list = column![bold(heading)].spacing(10).width(Fill);
        for (name, option) in [
            (none, Messages::None),
            ("Include relevant extract", Messages::Extract),
            ("Include full", Messages::Full),
        ] {
            list = list.push(
                radio(name, option, Some(mode), move |value| {
                    send(E::Mode(i, value))
                })
                .size(16)
                .text_size(14),
            );
        }
        let limit = &self.limits[i];
        let mut on = checkbox(limit.enabled)
            .size(16)
            .text_size(14)
            .label("Limit to");
        if mode != Messages::None {
            on = on.on_toggle(move |v| send(E::Limit(i, v)));
        }
        let active = mode != Messages::None && limit.enabled;
        let input: View = if active {
            field("", &limit.bytes, move |s| send(E::Bytes(i, s)))
                .width(88)
                .into()
        } else {
            text_input("", &limit.bytes)
                .padding([4, 7])
                .size(13)
                .width(88)
                .into()
        };
        let adjust = |name: &'static str, delta| {
            let mut b = button(label(name)).padding([0, 6]);
            if active {
                b = b.on_press(send(E::Adjust(i, delta)));
            }
            b.style(button::secondary)
        };
        list.push(
            row![
                on,
                input,
                column![adjust("＋", 500), adjust("−", -500)],
                label("bytes")
            ]
            .spacing(6)
            .align_y(Center),
        )
        .push(
            label(format!(
                "Attached to {count} of {}",
                findings(self.issues.len())
            ))
            .size(13),
        )
        .into()
    }
    fn messages(&self) -> View<'_> {
        let mut page=column![row![self.message_options(0),self.message_options(1)].spacing(30),hline(),
            label("Only messages attached to a finding are included. Separate traffic with a matching URL stays out of the report.")].spacing(14);
        if !self.plan.options.html && !self.plan.options.base64 {
            page = page.push(bold(
                "Plain XML can lose binary data. Choose Base64 in the first step to preserve bytes.",
            ));
        }
        page.into()
    }
    fn types(&self) -> View<'_> {
        let mut rows = column![].width(Fill);
        for (index, kind) in self.types.iter().enumerate().skip(self.offset).take(100) {
            let name = if kind.name.is_empty() {
                "(untitled)"
            } else {
                &kind.name
            };
            rows = rows.push(
                row![
                    container(
                        checkbox(kind.selected)
                            .size(15)
                            .on_toggle(move |v| send(E::Type(index, v)))
                    )
                    .center_x(36),
                    container(label(name).wrapping(text::Wrapping::None))
                        .width(Fill)
                        .clip(true),
                    label(kind.count.to_string()).width(70)
                ]
                .height(22)
                .align_y(Center),
            );
        }
        let mut panel = column![
            row![
                btn("Select all", send(E::All(true))),
                btn("Select none", send(E::All(false))),
                space().width(10),
                check(
                    "Include false positives",
                    self.plan.options.false_positives,
                    E::FalsePositives
                )
            ]
            .align_y(Center)
            .spacing(8),
            paper(
                column![
                    paper(
                        row![
                            space().width(36),
                            label("Issue type").width(Fill),
                            label("Count").width(70)
                        ]
                        .height(25)
                        .align_y(Center),
                        HEAD
                    )
                    .width(Fill),
                    scrollable(rows).id("report-types").height(Fill)
                ],
                WHITE
            )
            .height(Fill)
            .width(Fill)
        ]
        .height(Fill)
        .spacing(8);
        if self.types.len() > 100 {
            panel = panel.push(
                row![
                    link("‹ Previous", send(E::Page(self.offset.saturating_sub(100)))),
                    label(format!(
                        "{}–{} of {}",
                        self.offset + 1,
                        (self.offset + 100).min(self.types.len()),
                        self.types.len()
                    )),
                    link("Next ›", send(E::Page(self.offset + 100)))
                ]
                .spacing(10),
            );
        }
        panel.into()
    }
    fn structure(&self) -> View<'_> {
        let o = &self.plan.options;
        let caption = |name: &'static str| label(name).width(169);
        let by = match o.organise {
            Organise::ByType => "By type",
            Organise::BySeverity => "By severity",
            Organise::BySite => "By URL",
        };
        let level = match o.contents_levels {
            1 => "1",
            2 => "2",
            _ => "None",
        };
        let mut body = column![
            row![
                caption("File:"),
                field("Report file", &self.file, |v| send(E::File(v))),
                if self.choosing {
                    disabled("Choosing file…")
                } else {
                    btn("Choose file...", send(E::Choose)).into()
                }
            ]
            .spacing(8)
            .align_y(Center)
        ]
        .spacing(10);
        if o.html {
            body = body
                .push(
                    row![
                        caption("Report title:"),
                        field("Kibo Scanner Report", &o.title, |s| send(E::Title(s)))
                    ]
                    .spacing(8)
                    .align_y(Center),
                )
                .push(
                    row![
                        caption("Issue organisation:"),
                        pick_list(["By type", "By severity", "By URL"], Some(by), |s| send(
                            E::Organise(match s {
                                "By severity" => Organise::BySeverity,
                                "By URL" => Organise::BySite,
                                _ => Organise::ByType,
                            })
                        ))
                        .text_size(14)
                    ]
                    .spacing(8)
                    .align_y(Center),
                )
                .push(
                    row![
                        caption("Table of contents levels:"),
                        pick_list(["1", "2", "None"], Some(level), |s| send(E::Levels(
                            match s {
                                "1" => 1,
                                "2" => 2,
                                _ => 0,
                            }
                        )))
                        .text_size(14)
                    ]
                    .spacing(8)
                    .align_y(Center),
                )
                .push(
                    container(
                        column![
                            check("Summary table", o.summary_table, E::Table),
                            check("Summary bar chart", o.summary_chart, E::Chart)
                        ]
                        .spacing(8),
                    )
                    .padding(iced::Padding::ZERO.left(177)),
                );
        }
        let count = self.issues.iter().filter(|i| self.plan.includes(i)).count();
        body.push(
            label(format!(
                "{} will be written. Reports can contain sensitive data.",
                findings(count)
            ))
            .size(13),
        )
        .into()
    }
    fn progress(&self) -> View<'_> {
        if matches!(self.progress, Progress::Writing) {
            return bold("Generating…").into();
        }
        let (amount, status, caption) = match &self.progress {
            Progress::Done(info) => (
                100.,
                "Report completed",
                format!(
                    "{}, {} bytes written to {}",
                    findings(info.issues),
                    info.bytes,
                    self.file
                ),
            ),
            Progress::Failed(e) => (
                0.,
                "Failed",
                format!("The report could not be written. {e}"),
            ),
            _ => (0., "Generating…", String::new()),
        };
        let message = if amount == 100. {
            bold(status).color(WHITE)
        } else {
            bold(status)
        };
        let bar = stack![
            progress_bar(0.0..=100., amount)
                .girth(29)
                .style(|theme| progress_bar::Style {
                    background: surface(theme, HEAD).into(),
                    bar: surface(theme, ACCENT).into(),
                    border: iced::Border::default().rounded(2)
                }),
            container(message).center_x(Fill).center_y(29)
        ];
        column![bar, scrollable(label(caption))].spacing(12).into()
    }
}

impl App {
    pub(crate) fn report_view(&self) -> View<'_> {
        let Some(w) = &self.report else {
            return space().into();
        };
        let writing = matches!(w.progress, Progress::Writing);
        let busy = writing || w.choosing;
        let complete = matches!(w.progress, Progress::Done(_));
        let close = if busy {
            None
        } else {
            Some(link("×", send(E::Close)))
        };
        let titlebar = row![title("Report issues"), space().width(Fill), close].align_y(Center);
        if w.issues.is_empty() {
            return column![
                titlebar,
                hline(),
                label("There are no issues to report for this selection."),
                row![space().width(Fill), primary("Close", send(E::Close))]
            ]
            .spacing(12)
            .width(420)
            .into();
        }
        let (heading, note, body) = match w.step {
            Step::Format => (
                "Select the report format",
                "Choose a readable report, or the issue data for another tool to read.",
                w.format(),
            ),
            Step::Details => (
                "Select the types of details to include",
                "Each kind of detail is included for the issues that have it.",
                w.details(),
            ),
            Step::Messages => (
                "Select how HTTP messages should be shown",
                if w.plan.options.html {
                    "A relevant extract includes headers and the part of the body around the evidence."
                } else {
                    "In XML, both extract and full include all stored bytes up to the chosen limit."
                },
                w.messages(),
            ),
            Step::Types => (
                "Select the issue types to include",
                "Untick a type to leave every issue of that type out.",
                w.types(),
            ),
            Step::Structure => (
                "Select the file and the structure",
                "Choose where the report is saved and how it is laid out.",
                w.structure(),
            ),
            Step::Progress => (
                "Generating report",
                "The report is written to the file you chose.",
                w.progress(),
            ),
        };
        let mut actions = row![space().width(Fill)].spacing(7).align_y(Center);
        if !complete && !busy {
            actions = actions.push(btn("Cancel", send(E::Close)));
        }
        if !complete {
            actions = if w.step == Step::Format || busy {
                actions.push(disabled("Back"))
            } else {
                actions.push(btn("Back", send(E::Back)))
            };
        }
        actions = if busy {
            actions.push(disabled("Next"))
        } else {
            actions.push(primary(
                if w.step == Step::Progress {
                    "Close"
                } else {
                    "Next"
                },
                send(E::Next),
            ))
        };
        let page = column![
            bold(heading).size(20),
            label(note).size(14),
            space().height(4),
            container(body).width(Fill).height(Fill),
            (!w.notice.is_empty()).then(|| label(&w.notice)),
            (!w.error.is_empty()).then(|| label(&w.error).tone(SEVERITIES[0])),
            actions
        ]
        .spacing(9)
        .padding([10, 12])
        .height(Fill);
        column![titlebar, hline(), page]
            .width(696)
            .height(476f32.min(self.height / self.zoom - 45.))
            .spacing(8)
            .into()
    }
}
