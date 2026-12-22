//! Search and edit the same action catalog as the other desktop frontend.
use super::*;
use crate::{
    hotkey_actions::{ACTIONS, Action},
    platform::shortcut,
    shortcuts::{self, Bindings},
};
use iced::{
    Center, Fill, Length,
    keyboard::{self, Key, key::Named},
    widget::{column, *},
};

#[derive(Default)]
pub(super) struct PageState {
    filter: String,
    selected: Option<usize>,
    edit: Option<Edit>,
}
struct Edit {
    index: usize,
    key: String,
    error: bool,
}

#[derive(Debug, Clone)]
pub enum Input {
    Filter(String),
    Select(usize),
    Navigate(bool),
    Edit(usize),
    Capture(Option<String>),
    Default,
    Clear,
    Cancel,
    Confirm,
    Reset,
}

fn send(input: Input) -> M {
    M::Settings(super::Event::Hotkey(input))
}

fn action_label(action: &Action) -> &'static str {
    match action.name {
        "Delete line" => "Delete line / Smart decode selection in Repeater",
        name => name,
    }
}

impl PageState {
    fn filtered<'a>(
        &'a self,
        bindings: &'a Bindings,
    ) -> impl Iterator<Item = (usize, &'static Action)> + 'a {
        let q = self.filter.trim().to_lowercase();
        ACTIONS.iter().enumerate().filter(move |(_, a)| {
            q.is_empty()
                || [
                    action_label(a),
                    a.category,
                    bindings.get(a),
                    shortcut(bindings.get(a)).as_ref(),
                ]
                .iter()
                .any(|s| s.to_lowercase().contains(&q))
        })
    }

    pub(super) fn scroll_to_selection(&self, bindings: &Bindings) -> Task<M> {
        let index = self
            .filtered(bindings)
            .position(|(i, _)| Some(i) == self.selected)
            .unwrap_or(0);
        operation::scroll_to(
            "hotkey-table",
            operation::AbsoluteOffset {
                x: 0.,
                y: index.saturating_sub(4) as f32 * 25.,
            },
        )
    }

    pub(super) fn update(&mut self, input: Input, bindings: &mut Bindings) {
        use Input::*;
        match input {
            Filter(q) => {
                self.filter = q;
                self.selected = None;
            }
            Select(i) => self.selected = Some(i),
            Navigate(down) => {
                let rows: Vec<_> = self.filtered(bindings).map(|(i, _)| i).collect();
                let at = rows.iter().position(|i| Some(*i) == self.selected);
                let index = match at {
                    Some(n) if down => (n + 1).min(rows.len() - 1),
                    Some(n) => n.saturating_sub(1),
                    None => 0,
                };
                self.selected = rows.get(index).copied();
            }
            Edit(i) => {
                let Some(action) = ACTIONS.get(i) else { return };
                self.selected = Some(i);
                self.edit = Some(self::Edit {
                    index: i,
                    key: bindings.get(action).into(),
                    error: false,
                });
            }
            Reset => {
                *bindings = Bindings::default();
                self.selected = None;
            }
            Cancel => self.edit = None,
            Confirm => {
                if let Some(edit) = self.edit.take() {
                    bindings.assign(&ACTIONS[edit.index], edit.key);
                    if !self.filtered(bindings).any(|(i, _)| i == edit.index) {
                        self.selected = None;
                    }
                }
            }
            Capture(_) | Default | Clear => {
                let Some(edit) = &mut self.edit else { return };
                edit.error = false;
                match input {
                    Capture(Some(key)) => edit.key = key,
                    Capture(None) => edit.error = true,
                    Default => edit.key = ACTIONS[edit.index].default_binding.into(),
                    _ => edit.key.clear(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

impl Settings {
    pub(crate) fn recording(&self) -> bool {
        self.hotkeys.edit.is_some()
    }
    pub(crate) fn close_hotkeys(&mut self) {
        self.hotkeys = PageState::default();
    }

    pub(crate) fn hotkey_input(&self, ev: &keyboard::Event) -> Option<M> {
        if self.page != Page::Hotkeys || self.manage {
            return None;
        }
        let keyboard::Event::KeyPressed {
            key, repeat: false, ..
        } = ev
        else {
            return None;
        };
        if self.recording() {
            let input = match key.as_ref() {
                Key::Named(Named::Escape) => Input::Cancel,
                Key::Named(Named::Enter) => Input::Confirm,
                Key::Named(
                    Named::Control
                    | Named::Shift
                    | Named::Alt
                    | Named::Meta
                    | Named::Tab
                    | Named::Super
                    | Named::AltGraph,
                ) => return Some(M::Ignore),
                _ => Input::Capture(shortcuts::combo(ev)),
            };
            return Some(send(input));
        }
        match key.as_ref() {
            Key::Named(Named::Enter) => self.hotkeys.selected.map(|i| send(Input::Edit(i))),
            Key::Named(Named::ArrowUp | Named::ArrowDown) => Some(send(Input::Navigate(
                key.as_ref() == Key::Named(Named::ArrowDown),
            ))),
            _ => None,
        }
    }
    pub(super) fn hotkey_table(&self) -> View<'_> {
        let bindings = &self.store.current.hotkeys;
        let mut rows = column![].width(Fill);
        let mut count = 0;
        for (i, action) in self.hotkeys.filtered(bindings) {
            let bg = if self.hotkeys.selected == Some(i) {
                SELECTED
            } else if self.store.current.zebra && count % 2 == 1 {
                BG
            } else {
                WHITE
            };
            let (code, fallback) = match action.icon {
                "send" => ("\u{e72a}", "→"),
                "copy" => ("\u{e8c8}", "⧉"),
                "plus" => ("\u{e710}", "+"),
                "minus" => ("\u{e738}", "−"),
                "pencil" => ("\u{e70f}", "✎"),
                "trash" => ("\u{e74d}", "×"),
                "layers" => ("\u{e8b7}", "▤"),
                "save" => ("\u{e74e}", "↓"),
                "note" => ("\u{e70b}", "▤"),
                "globe" => ("\u{e774}", "◎"),
                "sitemap" => ("\u{e8b7}", "▤"),
                _ => ("", ""),
            };
            let name = row![
                container(glyph(code, fallback, 14.)).center_x(21),
                label(action_label(action)).wrapping(text::Wrapping::None)
            ]
            .align_y(Center)
            .spacing(5);
            let cells = row![
                container(name)
                    .clip(true)
                    .width(Length::FillPortion(490))
                    .padding([0, 4]),
                cell(action.category, 248, 25),
                cell(shortcut(bindings.get(action)), 255, 25)
            ]
            .height(25)
            .align_y(Center);
            let line = mouse_area(paper(cells, bg).width(Fill))
                .on_press(send(Input::Select(i)))
                .on_double_click(send(Input::Edit(i)));
            rows = rows.push(
                tooltip(
                    line,
                    paper(label(action_label(action)), HEAD).padding(5),
                    tooltip::Position::FollowCursor,
                )
                .delay(iced::time::Duration::from_millis(600)),
            );
            count += 1;
        }
        if count == 0 {
            rows = rows.push(container(label("No matching actions")).padding(12));
        }
        let table = column![
            header(&[("Action", 490), ("Category", 248), ("Hotkey", 255)]),
            scrollable(rows).id("hotkey-table").height(Fill)
        ]
        .height(Fill);
        let heading = row![
            title("Hotkeys").size(17),
            space().width(Fill),
            link("Restore defaults", send(Input::Reset))
        ]
        .align_y(Center);
        let search = row![
            field("Search", &self.hotkeys.filter, |v| send(Input::Filter(v))).width(233),
            space().width(Fill),
            label(if count == 1 {
                "1 action".into()
            } else {
                format!("{count} actions")
            })
        ]
        .align_y(Center);
        let content = column![
            heading,
            label("Keyboard shortcuts for common actions."),
            label(if cfg!(target_os = "macos") {
                "Double-click an action or press Enter to change its hotkey. Use Cmd with a key. You can also add Shift or Option."
            } else {
                "Double-click an action or press Enter to change its hotkey. Use Ctrl with a key. You can also add Shift or Alt."
            }),
            search,
            paper(paper(table,WHITE),LINE).padding(1).height(Fill),
            label("Actions apply where the corresponding tool or menu command is available.").size(12)
        ].spacing(10).padding(17).height(Fill);
        paper(paper(content, WHITE), LINE)
            .padding(1)
            .height(Fill)
            .into()
    }
    pub(super) fn hotkey_dialog(&self) -> View<'_> {
        let edit = self.hotkeys.edit.as_ref().expect("editing a shortcut");
        let action = &ACTIONS[edit.index];
        let warning = if edit.error {
            if cfg!(target_os = "macos") {
                "Use Cmd with a letter, number, navigation or function key.".into()
            } else {
                "Use Ctrl with a letter, number, navigation or function key.".into()
            }
        } else if let Some(other) = self
            .store
            .current
            .hotkeys
            .bound(&edit.key)
            .filter(|a| a.name != action.name)
        {
            format!(
                "Already assigned to “{}”, which will be unassigned.",
                other.name
            )
        } else {
            String::new()
        };
        let content = column![
            title("Edit hotkey").size(17),
            hline(),
            label(format!(
                "Press the new hotkey for “{}”",
                action_label(action)
            )),
            row![
                paper(
                    mono(shortcut(if edit.key.is_empty() {
                        "Unassigned"
                    } else {
                        &edit.key
                    })),
                    SELECTED
                )
                .padding([7, 10])
                .width(Fill),
                btn("Reset to default", send(Input::Default)),
                btn("Clear", send(Input::Clear))
            ]
            .align_y(Center)
            .spacing(8),
            label(warning).tone(ACCENT).height(38),
            row![
                space().width(Fill),
                primary("OK", send(Input::Confirm)),
                btn("Cancel", send(Input::Cancel))
            ]
            .spacing(8)
        ]
        .width(460)
        .spacing(12)
        .padding(18);
        let shade = container(space())
            .center(Fill)
            .style(|_| container::Style::default().background(Color::BLACK.scale_alpha(0.2)));
        stack![
            opaque(shade),
            container(opaque(paper(paper(content, WHITE), LINE).padding(1))).center(Fill)
        ]
        .into()
    }
}
