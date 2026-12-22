//! Extensions workspace. Only the native folder picker touches the filesystem.
//! Folder choices and their order belong to the current UI session.
mod installed;
mod pages;
mod reference;
#[cfg(test)]
mod tests;

use super::{App, Message as M, Popup, Tab, Task, View, settings, widgets::*};
use iced::{Center, Color, Fill, Length, widget::*};
use std::path::{Path, PathBuf};

pub(super) const PAGES: &[&str] = &[
    "Installed",
    "Store",
    "APIs",
    "Custom scan checks",
    "Script library",
    "Extensions settings",
];
pub(super) const SETTINGS: usize = PAGES.len() - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dialog {
    Add,
    Help(usize),
    SearchOptions,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Detail {
    #[default]
    Details,
    Output,
    Errors,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Picker {
    Extension,
    DefaultDirectory,
}

#[derive(Clone, Debug)]
pub(super) enum Event {
    Add,
    Browse(Picker),
    Picked(Picker, u64, Option<PathBuf>),
    ClearDirectory,
    Confirm,
    Select(usize),
    Search(String),
    Remove,
    Move(bool),
    Detail(Detail),
    Reference(reference::Action),
}

#[derive(Default)]
pub(super) struct State {
    folders: Vec<PathBuf>,
    selected: Option<usize>,
    query: String,
    detail: Detail,
    draft: Option<PathBuf>,
    directory: Option<PathBuf>,
    picker_id: u64,
    reference: reference::Reference,
}

fn send(event: Event) -> M {
    M::Extension(event)
}

fn folder_name(path: &Path) -> std::borrow::Cow<'_, str> {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
}

impl App {
    pub(super) fn extension_event(&mut self, event: Event) -> Task<M> {
        use Event as E;
        let adding = self.popup == Some(Popup::Extension(Dialog::Add));
        let state = &mut self.extensions;
        match event {
            E::Add => {
                state.draft = None;
                state.picker_id += 1;
                self.go(Tab::Extensions, 0);
                self.popup = Some(Popup::Extension(Dialog::Add));
            }
            E::Browse(picker) => {
                if picker == Picker::Extension && !adding {
                    return Task::none();
                }
                state.picker_id += 1;
                let ticket = state.picker_id;
                let start = state.directory.clone();
                return Task::perform(
                    async move {
                        let mut dialog = rfd::AsyncFileDialog::new().set_title(match picker {
                            Picker::Extension => "Select extension folder",
                            Picker::DefaultDirectory => "Choose the starting folder",
                        });
                        if let Some(start) = start {
                            dialog = dialog.set_directory(start);
                        }
                        dialog
                            .pick_folder()
                            .await
                            .map(|handle| handle.path().to_owned())
                    },
                    move |path| send(E::Picked(picker, ticket, path)),
                );
            }
            E::Picked(picker, ticket, path) => {
                if ticket == state.picker_id {
                    state.picker_id += 1;
                    match picker {
                        Picker::Extension if adding && path.is_some() => state.draft = path,
                        Picker::DefaultDirectory
                            if self.settings.id.is_some() && path.is_some() =>
                        {
                            state.directory = path;
                        }
                        _ => {}
                    }
                }
            }
            E::ClearDirectory => {
                state.picker_id += 1;
                state.directory = None;
            }
            E::Confirm if adding => {
                let Some(path) = state.draft.take() else {
                    return Task::none();
                };
                let i = state
                    .folders
                    .iter()
                    .position(|p| p == &path)
                    .unwrap_or_else(|| {
                        state.folders.push(path);
                        state.folders.len() - 1
                    });
                state.selected = Some(i);
                state.query.clear();
                state.detail = Detail::Details;
                self.popup = None;
                return state.reveal_selection();
            }
            E::Search(query) => {
                state.query = query;
                if !state.selected.is_some_and(|i| state.visible(i)) {
                    state.selected = None;
                }
                return operation::snap_to("extension-list", operation::RelativeOffset::START);
            }
            E::Select(i) if state.visible(i) => state.selected = Some(i),
            E::Remove => {
                if let Some(i) = state.selected.take() {
                    state.folders.remove(i);
                    state.selected = (i..state.folders.len())
                        .chain((0..i).rev())
                        .find(|&j| state.visible(j));
                    return state.reveal_selection();
                }
            }
            E::Move(up) => {
                if let Some((i, j)) = state.neighbour(up) {
                    state.folders.swap(i, j);
                    state.selected = Some(j);
                    return state.reveal_selection();
                }
            }
            E::Detail(detail) => state.detail = detail,
            E::Reference(action) => state.reference.update(action),
            _ => {}
        }
        Task::none()
    }
}

impl State {
    fn visible(&self, i: usize) -> bool {
        self.folders.get(i).is_some_and(|path| {
            let q = self.query.trim().to_lowercase();
            q.is_empty() || "folder".contains(&q) || folder_name(path).to_lowercase().contains(&q)
        })
    }

    // Up and Down swap adjacent *visible* rows. Hidden folders keep their place.
    fn neighbour(&self, up: bool) -> Option<(usize, usize)> {
        let i = self.selected?;
        let j = if up {
            (0..i).rev().find(|&j| self.visible(j))
        } else {
            (i + 1..self.folders.len()).find(|&j| self.visible(j))
        }?;
        Some((i, j))
    }

    fn reveal_selection(&self) -> Task<M> {
        let Some(i) = self.selected else {
            return Task::none();
        };
        let n = (0..i).filter(|&j| self.visible(j)).count();
        let total = (0..self.folders.len()).filter(|&j| self.visible(j)).count();
        operation::snap_to(
            "extension-list",
            operation::RelativeOffset {
                x: 0.,
                y: n as f32 / total.saturating_sub(1).max(1) as f32,
            },
        )
    }

    pub(super) fn view(&self, page: usize) -> View<'_> {
        match page {
            1..=4 => responsive(move |size| {
                let width = size.width.max(800.);
                let content = match page {
                    1 => self.store(width),
                    2 => self.reference.view(width),
                    _ => self.library(page, width),
                };
                if size.width < width || size.height < 325. {
                    scrollable(
                        container(content)
                            .height(size.height.max(325.))
                            .width(width),
                    )
                    .direction(scrollable::Direction::Both {
                        vertical: Default::default(),
                        horizontal: Default::default(),
                    })
                    .height(Fill)
                    .width(Fill)
                    .into()
                } else {
                    content
                }
            })
            .into(),
            SETTINGS => container(btn(
                "Extensions settings",
                settings::Page::Extensions.open(),
            ))
            .center(Fill)
            .into(),
            _ => self.installed(),
        }
    }
}

const MUTED: Color = Color::from_rgb8(107, 107, 107);

fn help(page: usize) -> View<'static> {
    let icon = container(bold("?").size(13))
        .center(19)
        .style(|theme: &iced::Theme| container::Style {
            border: iced::Border::default()
                .width(1.5)
                .color(theme.palette().text)
                .rounded(10),
            ..Default::default()
        });
    tooltip(
        control(icon, M::Toggle(Popup::Extension(Dialog::Help(page))), CLEAR).padding(2),
        paper(label(format!("About {}", PAGES[page])), HEAD).padding(6),
        tooltip::Position::Bottom,
    )
    .into()
}

fn action(caption: &'static str, message: Option<M>) -> Button<'static, M> {
    let fg = if message.is_some() { INK } else { MUTED };
    button(bold(caption).size(13).tone(fg).center().width(Fill))
        .on_press_maybe(message)
        .padding([3, 6])
        .style(|theme: &iced::Theme, status| {
            let bg = match status {
                button::Status::Disabled => WHITE,
                button::Status::Active => HEAD,
                _ => SELECTED,
            };
            button::Style {
                background: Some(surface(theme, bg).into()),
                border: iced::Border::default()
                    .width(1)
                    .rounded(4)
                    .color(surface(theme, LINE)),
                ..Default::default()
            }
        })
}

fn unavailable(caption: &'static str) -> View<'static> {
    row![checkbox(false).size(15), muted(caption)]
        .spacing(7)
        .align_y(Center)
        .into()
}

fn framed<'a>(content: impl Into<View<'a>>) -> View<'a> {
    paper(paper(content, WHITE).width(Fill).height(Fill), LINE)
        .padding(1)
        .width(Fill)
        .height(Fill)
        .into()
}

fn muted<'a>(caption: impl text::IntoFragment<'a>) -> Text<'a> {
    label(caption).tone(MUTED)
}
