use super::*;
use crate::widgets::*;
use iced::{
    Center, Fill, Length,
    widget::{column, *},
};

fn send(event: E) -> M {
    M::Project(event)
}
fn file_row(mode: Mode, value: &str) -> View<'_> {
    row![
        label("File:").width(55).align_x(iced::Right),
        field("", value, move |s| send(E::File(mode, s))).on_submit(send(E::Next)),
        btn("Choose file...", send(E::Browse(mode)))
    ]
    .align_y(Center)
    .spacing(8)
    .into()
}
fn compact(value: &str, limit: usize, prefix: usize) -> String {
    let count = value.chars().count();
    if count <= limit {
        return value.to_string();
    }
    let head = value.chars().take(prefix).collect::<String>();
    let tail = value
        .chars()
        .skip(count - (limit - prefix - 1))
        .collect::<String>();
    format!("{head}…{tail}")
}

impl State {
    fn recent_list(&self, width: f32) -> View<'_> {
        let column_chars = |weight: f32| ((width * weight / 59. - 12.) / 7.1).max(12.) as usize;
        let names = column_chars(16.) + 2;
        let paths = column_chars(28.);
        let mut header = row![];
        for (name, sort, width) in [
            ("Name", Sort::Name, 16),
            ("File", Sort::File, 28),
            ("Last Accessed", Sort::Accessed, 15),
        ] {
            let mark = if self.form.sort != sort {
                ""
            } else if self.form.ascending {
                "  ⌃"
            } else {
                "  ⌄"
            };
            header = header
                .push(
                    control(
                        cell(format!("{name}{mark}"), 1, 25).width(Fill),
                        send(E::Order(sort)),
                        HEAD,
                    )
                    .padding(0)
                    .width(Length::FillPortion(width)),
                )
                .push(vline());
        }
        let mut list = column![].width(Fill);
        for (n, i) in self.recent.sorted(&self.form).into_iter().enumerate() {
            let entry = &self.recent.entries[i];
            let path = entry.path.to_string_lossy();
            let selected = self.form.mode == Mode::Open && self.form.open_file == path;
            let bg = if selected {
                iced::Color::from_rgb8(202, 218, 240)
            } else if n % 2 == 1 {
                BG
            } else {
                WHITE
            };
            let display_path = if path.chars().count() <= paths {
                path.to_string()
            } else {
                let root = entry.path.ancestors().last().unwrap_or(Path::new(""));
                let abbreviated = root.join("…").join(entry.name());
                let short = abbreviated.to_string_lossy();
                if short.chars().count() <= paths {
                    short.into_owned()
                } else {
                    compact(&path, paths, 3)
                }
            };
            let line = row![
                cell(compact(entry.name(), names, names - 9), 16, 22),
                cell(display_path, 28, 22),
                cell(entry.date(), 15, 22)
            ];
            let button = control(line, send(E::Recent(i)), bg).padding(0).width(Fill);
            list = list.push(tooltip(
                button,
                paper(label(path.into_owned()), HEAD)
                    .padding(5)
                    .max_width(620),
                tooltip::Position::Top,
            ));
        }
        container(column![
            paper(header.height(25), HEAD).width(Fill),
            scrollable(list).height(Fill)
        ])
        .padding(1)
        .width(Fill)
        .height(Fill)
        .style(|theme| {
            container::Style::default()
                .background(surface(theme, WHITE))
                .border(iced::Border::default().width(1).color(surface(theme, LINE)))
        })
        .into()
    }
}

impl App {
    pub(crate) fn project_chooser(&self) -> View<'_> {
        let state = &self.projects;
        let form = &state.form;
        let width = if state.welcome {
            state.welcome_width
        } else {
            920f32.min(self.width / self.zoom - 55.)
        };
        let choice = |name: &str, mode| {
            radio(name, mode, Some(form.mode), |m| send(E::Select(m)))
                .font(BOLD)
                .size(16)
                .text_size(14)
                .spacing(8)
                .width(225)
        };
        let header = row![
            glyph("\u{e897}", "?", 19.).tone(INK),
            label("Welcome to Kibo. Create a project or open one with the options below.")
                .width(Fill),
            app_logo(52),
            bold("Kibo").size(34)
        ]
        .spacing(9)
        .align_y(Center);
        let profile_buttons = kibo::core::ProjectProfile::ALL.into_iter().fold(
            row![label("Profile:").width(55).align_x(iced::Right)]
                .spacing(6)
                .align_y(Center),
            |r, profile| {
                let selected = form.profile == profile;
                let bg = if selected { SELECTED } else { HEAD };
                let caption = if selected {
                    bold(profile.label()).size(12)
                } else {
                    label(profile.label()).size(12)
                };
                r.push(control(caption, send(E::Profile(profile)), bg).padding([3, 8]))
            },
        );
        let new = row![
            choice("New project on disk", Mode::New),
            column![
                row![
                    label("Name:").width(55).align_x(iced::Right),
                    field("", &form.name, |name| send(E::Name(name))).on_submit(send(E::Next))
                ]
                .spacing(8)
                .align_y(Center),
                file_row(Mode::New, &form.new_file),
                profile_buttons,
                container(label(form.profile.description()).size(12))
                    .padding(iced::Padding::ZERO.left(63))
            ]
            .spacing(6)
        ]
        .spacing(10);
        let mut pause = checkbox(form.pause)
            .label("Pause automated tasks")
            .size(16)
            .text_size(14);
        if form.mode == Mode::Open {
            pause = pause.on_toggle(|on| send(E::Pause(on)));
        }
        let indent = iced::Padding::ZERO.left(63);
        let open = row![
            choice("Open existing project", Mode::Open),
            column![
                container(state.recent_list(width - 340.))
                    .padding(indent)
                    .height(Fill)
                    .width(Fill),
                file_row(Mode::Open, &form.open_file),
                container(
                    column![
                        label("Rust projects contain local data only. No project code is run.")
                            .size(13),
                        pause
                    ]
                    .spacing(6)
                )
                .padding(indent)
            ]
            .spacing(8)
            .height(Fill)
        ]
        .height(Fill)
        .spacing(10);
        let mut panel = column![
            header,
            choice("Temporary project in memory", Mode::Temporary),
            hline(),
            new,
            hline(),
            open
        ]
        .spacing(13);
        let live = self.live_intercept_edit_count() > 0;
        let pending = live || self.has_archived_intercept_edits();
        if self.dirty || pending {
            let caption = match (self.dirty, pending, live) {
                (true, _, true) => "Discard project and Intercept edits, including live drafts",
                (false, _, true) => "Discard Intercept edits, including live drafts",
                (true, true, _) => "Discard project changes and pending Intercept edits",
                (false, true, _) => "Discard pending Intercept edits",
                _ => "Discard unsaved changes in the current project",
            };
            panel = panel.push(
                row![
                    checkbox(form.discard)
                        .label(caption)
                        .text_size(14)
                        .size(16)
                        .on_toggle(|v| send(E::Discard(v))),
                    space().width(Fill),
                    pending.then(|| link("Review edits", send(E::ReviewIntercept))),
                ]
                .spacing(8)
                .align_y(Center),
            );
        }
        let working = matches!(
            self.project_file_phase,
            crate::files::ProjectFilePhase::Loading(_)
        );
        let notice = if working {
            label(&self.status)
        } else {
            label(&form.error).tone(SEVERITIES[0])
        };
        let recover = (!working
            && form.mode == Mode::Open
            && !form.error.is_empty()
            && !form.open_file.trim().is_empty())
        .then(|| {
            btn(
                "Recover",
                M::ProjectOpen(crate::files::OpenEvent::Recover(PathBuf::from(
                    form.open_file.trim(),
                ))),
            )
        });
        let buttons = row![
            container(notice.size(13))
                .width(Fill)
                .max_height(48)
                .clip(true),
            recover,
            control(
                container(label("Cancel")).center_x(63),
                send(E::Cancel),
                HEAD
            )
            .padding([6, 12]),
            control(
                container(bold("Next").color(WHITE)).center_x(63),
                send(E::Next),
                ACCENT
            )
            .padding([6, 12])
        ]
        .spacing(8)
        .align_y(Center);
        let body = paper(panel.push(buttons).height(Fill), BG).padding([14, 20]);
        if state.welcome {
            body.width(Fill).height(Fill).into()
        } else {
            body.width(width)
                .height(555f32.min(self.height / self.zoom - 52.))
                .into()
        }
    }

    pub(crate) fn exit_prompt(&self) -> View<'_> {
        let mut card = column![title("Exit Kibo?")].spacing(12);
        let live = self.live_intercept_edit_label();
        let archived = self.has_archived_intercept_edits();
        if let Some(drafts) = &live {
            card = card.push(label(format!(
                "Exiting will discard {drafts} in Intercept. Choose Review edits, then right-click a draft and choose Save item to keep a copy."
            )));
        }
        if archived {
            card = card.push(label(
                "Exiting will discard pending edits to archived Intercept messages.",
            ));
        }
        if self.dirty {
            card = card.push(label(
                "This project has unsaved changes. They will be lost if you exit.",
            ));
        }
        card.push(
            row![
                (live.is_some() || archived)
                    .then(|| link("Review edits", send(E::ReviewIntercept))),
                space().width(Fill),
                btn("Cancel", send(E::Cancel)),
                primary("Exit", send(E::Exit))
            ]
            .spacing(8),
        )
        .padding(6)
        .width(350)
        .into()
    }
}
