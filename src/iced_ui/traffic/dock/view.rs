use super::*;
use crate::traffic::divider;
use iced::alignment::Horizontal;
use iced::widget::column;

fn source(activity: Activity) -> &'static str {
    match activity {
        Activity::Listener(_)
        | Activity::ResponseCapture { .. }
        | Activity::InterceptExclusion(_)
        | Activity::InterceptQueueFull(_)
        | Activity::InterceptCancelled { .. }
        | Activity::InterceptEditsSkipped(_)
        | Activity::InterceptTimeout { .. }
        | Activity::ResponseSecurityHeaders { .. } => "Proxy",
        Activity::HeaderReview { .. } | Activity::AutoScan { .. } | Activity::AutoScanFailed => {
            "Dashboard"
        }
        Activity::TrafficImported(_) => "Logger",
        Activity::FindingsImported(_) => "Target",
        Activity::InteractionsImported(_) => "Collaborator",
        Activity::IntruderResultsOpened(_) => "Intruder",
        _ => "Kibo",
    }
}

pub(super) fn log_rows(
    log: &kibo::dashboard::activity::EventLog,
) -> Vec<(std::time::SystemTime, Activity, usize)> {
    let mut groups = Vec::new();
    for (time, activity) in log.newest() {
        match groups.last_mut() {
            Some((_, last, n)) if *last == activity => *n += 1,
            _ => groups.push((time, activity, 1)),
        }
    }
    groups
}

impl App {
    pub(crate) fn footer(&self) -> View<'_> {
        let mut footer = row![].align_y(Center).spacing(22);
        for (panel, count) in [
            (Panel::Log, self.events.newest().len()),
            (
                Panel::Issues,
                self.project.issues.len()
                    + self
                        .project
                        .header_audit
                        .as_ref()
                        .map_or(0, |a| a.findings.len()),
            ),
        ] {
            let caption = label(panel.name()).tone(if self.dock.panel == Some(panel) {
                ACCENT
            } else {
                INK
            });
            let tip = format!(
                "{} {}",
                count,
                if panel == Panel::Log {
                    "events"
                } else {
                    "issues"
                }
            );
            footer = footer.push(tooltip(
                control(caption, send(E::Toggle(panel)), CLEAR).padding([2, 2]),
                paper(label(tip), HEAD).padding(6),
                tooltip::Position::Top,
            ));
        }
        if self.index_active() {
            if self.traffic.index.is_failed() {
                footer = footer.push(label("Indexing failed"));
            } else if let Some(done) = self.traffic.index.progress() {
                footer = footer.push(label(format!(
                    "Indexing {done}/{}",
                    self.project.entries.len()
                )));
            } else if self.traffic.index.remaining(self.project.entries.len()) {
                footer = footer.push(label("Showing partial results"));
            }
        }
        footer = footer.push(
            container(label(&self.status).wrapping(text::Wrapping::None))
                .clip(true)
                .width(Fill)
                .align_x(Horizontal::Right),
        );
        if self.settings.store.current.memory {
            let (fps, renderer) = crate::frames::display(self.main_window);
            let info = format!(
                "{renderer}\n{}\n{}",
                crate::workers::details(),
                self.settings.listener_metrics()
            );
            footer = footer.push(tooltip(
                label(format!("{fps}   {}", crate::workers::summary()))
                    .wrapping(text::Wrapping::None),
                paper(label(info), HEAD).padding(8),
                tooltip::Position::Top,
            ));
        }
        if self.settings.store.current.memory
            && let Some((used, total)) = self.dock.memory
        {
            let gb = 1024_f64.powi(3);
            let amount = (45. * used as f32 / total.max(1) as f32).clamp(1., 45.);
            let reading = row![
                glyph("\u{e946}", "ⓘ", 16.),
                label(format!(
                    "Memory: {:.2} GB of {:.2} GB",
                    used as f64 / gb,
                    total as f64 / gb
                )),
                stack![bar(HEAD, 45, 8), bar(ACCENT, amount, 8)]
            ]
            .spacing(10)
            .align_y(Center);
            let tip = label(format!(
                "Kibo working set  ·  {} MiB\nPhysical memory  ·  {} MiB",
                used >> 20,
                total >> 20
            ));
            footer = footer.push(tooltip(
                reading,
                paper(tip, HEAD).padding(8),
                tooltip::Position::Top,
            ));
        }
        footer.into()
    }

    fn dock_log(&self) -> View<'_> {
        let mut list = column![].width(Fill);
        for (idx, (time, ev, n)) in log_rows(&self.events).into_iter().enumerate() {
            let time = chrono::DateTime::<chrono::Local>::from(time)
                .format("%H:%M:%S")
                .to_string();
            let message = if n == 1 {
                ev.to_string()
            } else {
                format!("[{n}]  {ev}")
            };
            let line = row![
                cell(time, 90, 23),
                cell(source(ev), 105, 23),
                row![cell(message, 1, 23), self.capture_link(ev)]
                    .width(iced::Length::FillPortion(870))
                    .align_y(Center)
                    .padding([0, 4])
            ];
            let bg = if idx % 2 == 1 && self.settings.store.current.zebra {
                BG
            } else {
                WHITE
            };
            list = list.push(paper(line, bg).width(Fill));
        }
        column![
            header(&[("Time", 90), ("Tool", 105), ("Message", 870)]),
            hline(),
            scrollable(list).id("dock-log").height(Fill).width(Fill),
            hline(),
            container(btn("clear", M::ClearEvents)).padding([4, 6])
        ]
        .height(Fill)
        .into()
    }

    fn bottom_height(&self) -> f32 {
        let h = self.height / self.zoom;
        let max = (h - 118. - 200.).max(142.);
        self.traffic.sizes.bottom.unwrap_or(320.).clamp(142., max)
    }
    pub(crate) fn workspace_height(&self) -> f32 {
        self.height / self.zoom
            - if self.dock.panel.is_some() {
                self.bottom_height() + super::super::GAP
            } else {
                0.
            }
    }
    pub(crate) fn with_bottom_panel<'a>(&'a self, workspace: View<'a>) -> View<'a> {
        let Some(panel) = self.dock.panel else {
            return workspace;
        };
        let h = self.bottom_height();
        let heading = row![
            bold(panel.name()),
            space().width(Fill),
            control(glyph("\u{e711}", "×", 14.), send(E::Toggle(panel)), CLEAR).padding(3)
        ]
        .align_y(Center)
        .padding([4, 10]);
        let area = match panel {
            Panel::Log => self.dock_log(),
            Panel::Issues => self.dock_issues(self.width / self.zoom),
        };
        let bottom = column![heading, hline(), area].height(h);
        let content: View<'_> = if self.workspace_height() < 530. {
            scrollable(container(workspace).width(Fill).height(390.))
                .width(Fill)
                .height(Fill)
                .into()
        } else {
            workspace
        };
        column![content, divider(Part::Bottom, h, true), bottom]
            .height(Fill)
            .width(Fill)
            .into()
    }

    pub(crate) fn dock_dialog(&self, dialog: Dialog) -> View<'_> {
        let state = &self.dock;
        let layout = &state.layout;
        let mut body = column![].spacing(9);
        let count = state.chosen.len();
        let noun = if count == 1 { "issue" } else { "issues" };
        match dialog {
            Dialog::Columns => {
                for (i, (name, _)) in table::COLUMNS.iter().enumerate() {
                    body = body.push(
                        checkbox(!layout.hidden[i])
                            .label(*name)
                            .on_toggle(move |on| send(E::Show(i, on))),
                    );
                }
                body = body.push(row![
                    btn("Restore default layout", send(E::Defaults)),
                    space().width(Fill),
                    primary("Close", M::Dismiss)
                ]);
            }
            Dialog::Filter => {
                body = body.push(bold("Show by severity"));
                for (i, name) in table::LEVELS.iter().enumerate() {
                    body = body.push(
                        checkbox(!layout.excluded[i])
                            .label(*name)
                            .on_toggle(move |on| send(E::Severity(i, on))),
                    );
                }
                body = body.push(row![
                    btn("Show all", send(E::FilterAll)),
                    space().width(Fill),
                    primary("Close", M::Dismiss)
                ]);
            }
            Dialog::Actions => {
                let mut can_mark = false;
                let mut can_restore = false;
                for (_, issue) in self
                    .issues()
                    .enumerate()
                    .filter(|(n, _)| state.chosen.contains(n))
                {
                    can_mark |= !issue.false_positive();
                    can_restore |= issue.reported_severity.is_some();
                }
                body = body
                    .push(bold(format!("{count} selected {noun}")).size(13))
                    .push(
                        control(
                            label(format!("Report selected {noun}")),
                            report::open(Selection::Chosen),
                            CLEAR,
                        )
                        .width(Fill),
                    )
                    .push(hline())
                    .push(bold("Set severity"));
                for level in ["High", "Medium", "Low", "Information"] {
                    body = body.push(
                        control(label(level), send(E::SetSeverity(level.into())), CLEAR)
                            .width(Fill),
                    );
                }
                for (name, mark, enabled) in [
                    ("False positive", true, can_mark),
                    ("As reported", false, can_restore),
                ] {
                    if enabled {
                        body =
                            body.push(control(label(name), send(E::Mark(mark)), CLEAR).width(Fill));
                    } else {
                        body = body.push(
                            container(label(name).tone(iced::Color::from_rgb8(140, 140, 140)))
                                .padding([5, 10]),
                        );
                    }
                }
                body = body.push(hline()).push(
                    control(
                        label(format!("Delete selected {noun}")),
                        M::Toggle(Popup::Dock(Dialog::Delete)),
                        CLEAR,
                    )
                    .width(Fill),
                );
            }
            Dialog::Delete => {
                body=body.push(label(format!("Remove {count} selected {noun} from this project? Captured traffic will be kept.")))
                    .push(row![space().width(Fill),btn("Cancel",M::Dismiss),primary("Delete",send(E::Delete))].spacing(8));
            }
        }
        body.into()
    }
}
