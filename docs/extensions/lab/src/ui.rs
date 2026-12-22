//! Single-package preview. Installation and tab state live only in this process.
use crate::Package;
use iced::{
    Center, Color, Element, Fill, Task, Theme,
    widget::{button, column, container, row, rule, space, text},
};
use std::sync::Arc;

#[cfg(test)]
mod tests;

const INK: Color = Color::from_rgb8(40, 36, 32);
const MUTED: Color = Color::from_rgb8(100, 91, 82);

fn control(label: &str, primary: bool) -> iced::widget::Button<'_, Message> {
    button(text(label).size(15))
        .padding([8, 16])
        .style(move |_, status| {
            let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
            let bg = match (primary, hover) {
                (true, true) => Color::from_rgb8(146, 65, 30),
                (true, false) => INK,
                (false, true) => Color::from_rgb8(238, 222, 197),
                (false, false) => Color::from_rgb8(244, 240, 232),
            };
            button::Style {
                background: Some(bg.into()),
                text_color: if primary { Color::WHITE } else { INK },
                border: iced::border::rounded(7),
                ..Default::default()
            }
        })
}

pub fn show(package: Package) -> anyhow::Result<()> {
    let pkg = Arc::new(package);
    iced::application(
        move || Preview::new(pkg.clone()),
        Preview::update,
        Preview::view,
    )
    .title("Kibo  /  Extension lab")
    .window_size((680., 440.))
    .theme(Theme::Light)
    .centered()
    .run()
    .map_err(|e| anyhow::anyhow!(e.to_string()))
}

#[derive(Debug, Clone)]
enum Message {
    Install,
    Enable,
    Manage,
    Open,
    Action(u8),
    Result(u64, Result<i32, String>),
    Disable,
    Remove,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Review,
    Installed,
    Enabled,
}

struct Preview {
    pkg: Arc<Package>,
    status: Status,
    in_tab: bool,
    value: Option<i32>,
    generation: u64,
    busy: bool,
    error: Option<String>,
}

impl Preview {
    fn new(pkg: Arc<Package>) -> Self {
        Self {
            pkg,
            status: Status::Review,
            in_tab: false,
            value: None,
            generation: 0,
            busy: false,
            error: None,
        }
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        use Message::*;
        match msg {
            Install if self.status == Status::Review => self.status = Status::Installed,
            Enable if self.status == Status::Installed => self.status = Status::Enabled,
            Manage => self.in_tab = false,
            Open if self.status == Status::Enabled => {
                self.in_tab = true;
                if self.value.is_none() && !self.busy {
                    return self.dispatch(None);
                }
            }
            Action(event)
                if self.in_tab
                    && !self.busy
                    && self.value.is_some()
                    && self
                        .pkg
                        .manifest
                        .tab
                        .actions
                        .iter()
                        .any(|a| a.event == event) =>
            {
                return self.dispatch(Some(event));
            }
            Result(generation, result) if self.busy && generation == self.generation => {
                self.busy = false;
                match result {
                    Ok(value) => self.value = Some(value),
                    Err(error) => {
                        self.error = Some(error);
                        self.status = Status::Installed;
                        self.in_tab = false;
                        self.value = None;
                    }
                }
            }
            Disable | Remove => {
                self.busy = false;
                self.error = None;
                self.in_tab = false;
                self.value = None;
                self.status = if matches!(msg, Remove) {
                    Status::Review
                } else {
                    Status::Installed
                };
            }
            _ => {}
        }
        Task::none()
    }

    fn dispatch(&mut self, event: Option<u8>) -> Task<Message> {
        self.busy = true;
        self.error = None;
        self.generation += 1;
        let generation = self.generation;
        let old = self.value.unwrap_or_default();
        let guest = self.pkg.guest.clone();
        Task::perform(
            async move { guest.call(event, old).map_err(|e| e.to_string()) },
            move |reply| Message::Result(generation, reply),
        )
    }

    fn view(&self) -> Element<'_, Message> {
        use Message::*;
        let m = &self.pkg.manifest;
        let tab = &m.tab;
        let mut tabs = row![control("Extensions", !self.in_tab).on_press(Manage)].spacing(8);
        if self.status == Status::Enabled {
            tabs = tabs.push(control(&tab.title, self.in_tab).on_press(Open));
        }
        let header = row![
            text("Kibo   /   Extension lab").size(21).color(INK),
            space().width(Fill),
            text("Local preview").size(14).color(MUTED)
        ]
        .align_y(Center);
        let mut page = column![header, tabs, rule::horizontal(1)].spacing(18);
        if self.in_tab {
            let mut actions = row![].spacing(10);
            for (i, action) in tab.actions.iter().enumerate() {
                actions = actions.push(
                    control(&action.label, i == 0 && !self.busy)
                        .on_press_maybe((!self.busy).then_some(Action(action.event))),
                );
            }
            page = page
                .push(text(tab.label.as_str()).size(19).color(MUTED))
                .push(text(self.value.map_or_else(|| "…".into(), |n| n.to_string())).size(56))
                .push(actions.wrap());
        } else {
            page = page
                .push(text(format!("{}  ·  v{}", m.name, m.version)).size(24))
                .push(text(format!(
                    "{} / {}   ·   Tab “{}”   ·   No permissions",
                    m.id, tab.id, tab.title
                )))
                .push(text(format!("SHA-256   {}", self.pkg.digest)).size(13));
            page = match self.status {
                Status::Review => {
                    page.push(control("Install for this session", true).on_press(Install))
                }
                Status::Installed => page.push(
                    row![
                        control("Enable", true).on_press(Enable),
                        control("Uninstall", false).on_press(Remove)
                    ]
                    .spacing(8),
                ),
                Status::Enabled => page.push(
                    row![
                        control("Open tab", true).on_press(Open),
                        control("Disable", false).on_press(Disable)
                    ]
                    .spacing(8),
                ),
            };
            if let Some(e) = &self.error {
                page = page.push(text(format!("Extension stopped: {e}")));
            }
        }
        container(iced::widget::scrollable(
            page.push(
                text("Closing this window clears the preview and its data.")
                    .size(13)
                    .color(MUTED),
            ),
        ))
        .padding(24)
        .width(Fill)
        .height(Fill)
        .into()
    }
}
