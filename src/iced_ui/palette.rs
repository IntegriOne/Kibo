//! Commands are derived from the same tabs and page labels used by the shell.
use super::{App, Message as M, Popup, Tab, View, widgets::*};
use iced::{
    Center, Fill, Task,
    widget::{column, *},
};

pub(super) const HOTKEYS: [(Tab, &str, &str); 5] = [
    (Tab::Proxy, "p", "Ctrl+Shift+P"),
    (Tab::Intruder, "1", "Ctrl+Shift+1"),
    (Tab::Repeater, "r", "Ctrl+Shift+R"),
    (Tab::Logger, "l", "Ctrl+Shift+L"),
    (Tab::Organizer, "o", "Ctrl+Shift+O"),
];

pub(super) fn shortcut(key: &str) -> M {
    HOTKEYS
        .iter()
        .find(|(_, letter, _)| letter.eq_ignore_ascii_case(key))
        .map_or(M::Ignore, |(tab, _, _)| M::Select(*tab))
}

struct Command {
    name: String,
    action: M,
    key: &'static str,
    setting: bool,
}

fn commands(query: &str) -> Vec<Command> {
    let query = query.to_lowercase();
    let mut result = Vec::new();
    let mut add = |name: String, action, key, setting| {
        let lower = name.to_lowercase();
        if query.split_whitespace().all(|part| lower.contains(part)) {
            result.push(Command {
                name,
                action,
                key,
                setting,
            });
        }
    };
    for tab in Tab::ALL {
        let main = format!("Go to {}", tab.label());
        let key = HOTKEYS
            .iter()
            .find(|(t, _, _)| *t == tab)
            .map_or("", |(_, _, k)| *k);
        add(main.clone(), M::Select(tab), key, false);
        for (page, name) in tab.pages().iter().enumerate() {
            if *name != "1" {
                add(
                    format!("{main} > {name}"),
                    crate::settings::route(tab, page).unwrap_or(M::Go(tab, page)),
                    "",
                    false,
                );
            }
        }
    }
    add("Open search window".into(), M::OpenSearch, "", false);
    add(
        "Target > Compare site maps".into(),
        M::CompareMaps,
        "",
        false,
    );
    for panel in [crate::dock::Panel::Log, crate::dock::Panel::Issues] {
        add(
            format!("Toggle bottom panel > {}", panel.name()),
            M::Dock(crate::dock::Event::Toggle(panel)),
            "",
            false,
        );
    }
    add(
        "Help > Diagnostics".into(),
        crate::help::open(crate::help::Dialog::Diagnostics),
        "",
        false,
    );
    add(
        "View > Reset text size".into(),
        M::Scale(100),
        "Ctrl+0",
        false,
    );
    add(
        "Report issues".into(),
        crate::report::open(crate::report::Selection::All),
        "",
        false,
    );
    for &page in crate::settings::Page::ALL {
        add(format!("Settings > {}", page.path()), page.open(), "", true);
    }
    for (name, action) in [
        (
            "User interface > Text size",
            crate::settings::Page::Display.open(),
        ),
        (
            "Tools > Comparer > Sync views",
            crate::settings::Page::Comparer.open(),
        ),
        ("Tools > Logger > Traffic filters", M::Toggle(Popup::Filter)),
        ("Tools > Target > Scope", M::Go(Tab::Target, 1)),
        (
            "Message editor > Request",
            M::Toggle(Popup::MessageOptions(false)),
        ),
        (
            "Message editor > Response",
            M::Toggle(Popup::MessageOptions(true)),
        ),
    ] {
        add(format!("Settings > {name}"), action, "", true);
    }
    result
}

impl App {
    fn palette_height(&self) -> f32 {
        (self.height / self.zoom - 155.).clamp(120., 400.)
    }

    pub(super) fn move_command(&mut self, down: bool) -> Task<M> {
        let end = commands(&self.palette).len().saturating_sub(1);
        self.palette_index = if down {
            (self.palette_index + 1).min(end)
        } else {
            self.palette_index.saturating_sub(1)
        };
        let y = (self.palette_index as f32 * 30. - self.palette_height() * 0.5).max(0.);
        operation::scroll_to("command-list", operation::AbsoluteOffset { x: 0., y })
    }

    pub(super) fn command_palette(&self) -> View<'_> {
        let matches = commands(&self.palette);
        let mut input = field(
            "Type to search actions and settings",
            &self.palette,
            M::Palette,
        )
        .id("palette");
        if let Some(command) = matches.get(self.palette_index) {
            input = input.on_submit(command.action.clone());
        }
        let mut list = column![].width(Fill);
        if matches.is_empty() {
            list = list.push(container(label("No matching commands")).padding(10));
        }
        for (i, command) in matches.into_iter().enumerate() {
            let selected = i == self.palette_index;
            let icon = if command.setting {
                glyph("\u{e713}", "⚙", 16.)
            } else {
                glyph("\u{e72a}", "→", 16.)
            };
            let icon = if selected {
                icon.on_accent_fg()
            } else {
                icon.tone(INK)
            };
            let mut content = row![icon].align_y(Center).spacing(8);
            let (main, path) = command
                .name
                .split_once(" > ")
                .unwrap_or((&command.name, ""));
            if let Some(name) = main.strip_prefix("Go to ") {
                let prefix = if selected {
                    label("Go to").on_accent_fg()
                } else {
                    label("Go to").tone(INK)
                };
                let target = if selected {
                    bold(name.to_owned()).on_accent_fg()
                } else {
                    bold(name.to_owned()).tone(INK)
                };
                content = content.push(prefix).push(target);
            } else {
                let caption = if selected {
                    label(main.to_owned()).on_accent_fg()
                } else {
                    label(main.to_owned()).tone(INK)
                };
                content = content.push(caption);
            }
            if !path.is_empty() {
                let trail = if selected {
                    label(format!("> {path}")).on_accent_fg()
                } else {
                    label(format!("> {path}")).tone(iced::Color::from_rgb8(107, 107, 107))
                };
                content = content.push(trail);
            }
            let key = crate::hotkey_actions::ACTIONS
                .iter()
                .find(|a| a.name == command.name)
                .map_or(command.key, |a| self.settings.store.current.hotkeys.get(a));
            let shortcut = if selected {
                label(crate::platform::shortcut(key)).on_accent_fg()
            } else {
                label(crate::platform::shortcut(key)).tone(iced::Color::from_rgb8(107, 107, 107))
            };
            content = content.push(space().width(Fill)).push(shortcut);
            list = list.push(
                control(
                    container(content).center_y(30).padding([0, 10]),
                    command.action,
                    if selected { ACCENT } else { CLEAR },
                )
                .padding(0)
                .width(Fill),
            );
        }
        column![
            row![glyph("\u{e721}", "?", 16.), input]
                .align_y(Center)
                .spacing(7),
            scrollable(list)
                .height(self.palette_height())
                .id("command-list")
        ]
        .spacing(8)
        .width(640)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_named_pages_settings_and_shortcuts_are_reachable() {
        assert!(
            commands("target compare")
                .iter()
                .any(|c| matches!(c.action, M::CompareMaps))
        );
        let all = commands("");
        for tab in Tab::ALL {
            for (index, name) in tab.pages().iter().enumerate() {
                if *name != "1" {
                    let expected = format!("Go to {} > {name}", tab.label());
                    let entry = all.iter().find(|c| c.name == expected).unwrap();
                    if let Some(M::Settings(crate::settings::Event::Open(page))) =
                        crate::settings::route(tab, index)
                    {
                        assert!(
                            matches!(entry.action,M::Settings(crate::settings::Event::Open(p)) if p==page)
                        );
                    } else {
                        assert!(matches!(entry.action,M::Go(t,i) if t==tab&&i==index));
                    }
                }
            }
        }
        assert!(matches!(
            commands("HTTP  proxy history")[0].action,
            M::Go(Tab::Proxy, 1)
        ));
        assert!(matches!(
            commands("sync views")[0].action,
            M::Settings(crate::settings::Event::Open(
                crate::settings::Page::Comparer
            ))
        ));
        assert!(matches!(shortcut("O"), M::Select(Tab::Organizer)));
        assert!(commands("unknown action").is_empty());
    }
}
