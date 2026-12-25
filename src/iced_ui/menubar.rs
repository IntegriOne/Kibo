//! Main menu and its cascading settings and text size choices.
use super::*;
use FileAction as F;
use Message as M;
use discover::Resource;
use iced::{
    Center, Fill,
    widget::{column, *},
};
use keyboard::{Key, key::Named};

const HEADINGS: [(&str, f32); 7] = [
    ("Kibo", 56.),
    ("Project", 66.),
    ("Intruder", 79.),
    ("Repeater", 79.),
    ("View", 56.),
    ("Engagement", 106.),
    ("Help", 54.),
];
const LEFT: f32 = 30.;
const TOP: f32 = 36.;
const WINDOW_BUTTON: f32 = 35.;
const ROW: f32 = 27.;
const PAD: f32 = 5.;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Menu {
    index: usize,
    row: Option<usize>,
    child: Option<usize>,
}

#[derive(Clone, Copy)]
enum Branch {
    User,
    Project,
    SwitchProject,
    Size,
    CopyConfig,
    NewTabBehavior,
    AutoPlace,
    AttackResults,
}

struct Item {
    name: std::borrow::Cow<'static, str>,
    action: M,
    branch: Option<Branch>,
    separator: bool,
}

fn item(name: impl Into<std::borrow::Cow<'static, str>>, action: M) -> Item {
    Item {
        name: name.into(),
        action,
        branch: None,
        separator: false,
    }
}
fn branch(name: &'static str, branch: Branch) -> Item {
    Item {
        branch: Some(branch),
        ..item(name, M::Ignore)
    }
}
impl Item {
    fn after_line(mut self) -> Self {
        self.separator = true;
        self
    }
    fn shortcut<'a>(&self, app: &'a App) -> &'a str {
        let keys = &app.settings.store.current.hotkeys;
        let action = match &self.action {
            M::OpenSearch => "Open search window",
            M::Settings(settings::Event::Open(settings::Page::Proxy)) => "Open settings window",
            M::Select(tab) => {
                let Some((_, _, key)) = palette::HOTKEYS.iter().find(|(t, _, _)| t == tab) else {
                    return "";
                };
                return hotkey_actions::ACTIONS
                    .iter()
                    .find(|a| a.default_binding == *key)
                    .map_or("", |a| keys.get(a));
            }
            M::Scale(_) => {
                let (binding, hint) = match self.name.as_ref() {
                    "Increase text size" => ("Ctrl+Equals", "Ctrl+="),
                    "Decrease text size" => ("Ctrl+Minus", "Ctrl+-"),
                    "Reset text size" => ("Ctrl+0", "Ctrl+0"),
                    _ => return "",
                };
                return if keys.bound(binding).is_none() {
                    hint
                } else {
                    ""
                };
            }
            _ => self.name.as_ref(),
        };
        hotkey_actions::ACTIONS
            .iter()
            .find(|a| a.name == action)
            .map_or("", |a| keys.get(a))
    }
}

impl Branch {
    fn items(self, app: &App) -> Vec<Item> {
        use settings::{Event as S, ProjectAction as A};
        match self {
            Self::User => vec![
                item("Restore defaults", M::Settings(S::Defaults)),
                item("Load user settings", M::Settings(S::Import)),
                item("Save user settings", M::Settings(S::Export)),
            ],
            Self::Project => vec![
                item("Project scope", settings::Page::Scope.open()),
                item("Automatic backup", settings::Page::Backup.open()),
                item("Logging", settings::Page::Logging.open()),
                item(
                    "Restore defaults…",
                    M::Settings(S::ProjectSettings(A::Restore)),
                )
                .after_line(),
                item(
                    "Load project settings",
                    M::Settings(S::ProjectSettings(A::Load)),
                ),
                item(
                    "Save project settings",
                    M::Settings(S::ProjectSettings(A::Save)),
                ),
                item("Load project scope", M::Settings(S::ScopeFile(false))).after_line(),
                item("Save project scope", M::Settings(S::ScopeFile(true))),
            ],
            Self::SwitchProject => {
                let recent = app.projects.recent_switch_entries();
                let mut out: Vec<Item> = if recent.is_empty() {
                    vec![item("(No recent projects)", M::Ignore)]
                } else {
                    recent
                        .into_iter()
                        .map(|(i, label)| {
                            item(label, M::Project(projects::Event::SwitchRecent(i)))
                        })
                        .collect()
                };
                out.push(item("Open project chooser…", M::File(F::New)).after_line());
                out
            }
            Self::Size => {
                let zoom = app.settings.store.current.zoom;
                vec![
                    item("Increase text size", M::Scale(zoom.saturating_add(25))),
                    item("Decrease text size", M::Scale(zoom.saturating_sub(25))),
                    item("Reset text size", M::Scale(100)),
                    item("100%", M::Scale(100)).after_line(),
                    item("125%", M::Scale(125)),
                    item("150%", M::Scale(150)),
                    item("200%", M::Scale(200)),
                ]
            }
            Self::CopyConfig => {
                let mut out = Vec::new();
                let active = app.tools.workspace.active;
                for (i, sheet) in app.tools.workspace.sheets.iter().enumerate() {
                    if i != active {
                        let label = format!("To tab {}", sheet.tab.title);
                        out.push(item(label, M::IntruderCopyConfig(Some(i))));
                    }
                }
                let new_tab = item("To a new tab", M::IntruderCopyConfig(None));
                out.push(if out.is_empty() {
                    new_tab
                } else {
                    new_tab.after_line()
                });
                out
            }
            Self::NewTabBehavior => {
                use settings::{Change, NewTab};
                vec![
                    item(
                        "Use default attack config",
                        M::Settings(S::Change(Change::IntruderNewTab(NewTab::Default))),
                    ),
                    item(
                        "Copy config from first tab",
                        M::Settings(S::Change(Change::IntruderNewTab(NewTab::FirstTab))),
                    ),
                    item(
                        "Copy config from last tab",
                        M::Settings(S::Change(Change::IntruderNewTab(NewTab::LastTab))),
                    ),
                ]
            }
            Self::AutoPlace => {
                use settings::Change;
                vec![
                    item(
                        "Replace base parameter value",
                        M::Settings(S::Change(Change::IntruderAutoPlace(false))),
                    ),
                    item(
                        "Append to base parameter value",
                        M::Settings(S::Change(Change::IntruderAutoPlace(true))),
                    ),
                ]
            }
            Self::AttackResults => {
                if app.attack_runs.retained.is_empty() {
                    vec![item("(No hidden attack results)", M::Ignore)]
                } else {
                    app.attack_runs
                        .retained
                        .iter()
                        .enumerate()
                        .map(|(i, w)| {
                            let state = if w.running() { "running" } else { "finished" };
                            item(format!("{} ({state})", w.title), M::ReopenAttack(i))
                        })
                        .collect()
                }
            }
        }
    }
}

impl Menu {
    pub(super) fn new(index: usize) -> Self {
        Self {
            index,
            row: None,
            child: None,
        }
    }
    fn items(self) -> Vec<Item> {
        use help::Dialog as H;
        match self.index {
            0 => vec![
                item("Search", M::OpenSearch),
                item("Settings", settings::Page::Proxy.open()).after_line(),
                item("Configuration library", settings::Page::Library.open()),
                branch("User settings", Branch::User),
                item("Collaborator client", M::Select(Tab::Collaborator)).after_line(),
                item("Save state", M::File(F::Save)).after_line(),
                item("Restore state", M::File(F::Open)),
                item("Exit", M::Window(Window::Exit)).after_line(),
            ],
            1 => vec![
                branch("Switch project", Branch::SwitchProject),
                branch("Project settings", Branch::Project).after_line(),
                item("Rename", M::Toggle(Popup::RenameProject)),
                item("Save copy", M::Toggle(Popup::CopyProject)),
                item("Import project file", M::File(F::Open)),
                item("Project size", M::Toggle(Popup::Project)).after_line(),
                item("New", M::File(F::New)).after_line(),
                item("Save", M::File(F::Save)),
                item("Save as...", M::File(F::SaveAs)),
                item("Import traffic", M::File(F::Traffic)),
                item("Import findings", M::File(F::Issues)),
                item("Report issues", report::open(report::Selection::All)),
            ],
            2 => vec![
                item(
                    "Start attack",
                    M::Tool(tools::Event::Review(tools::intruder::Event::Start)),
                ),
                item("Open saved attack", M::File(F::AttackOpenSaved)),
                item("Send to Repeater", M::IntruderToRepeater),
                item("Save attack config…", M::File(F::AttackSaveConfig)).after_line(),
                item("Load attack config…", M::File(F::AttackLoadConfig)),
                branch("Copy attack config", Branch::CopyConfig),
                branch("New tab behavior", Branch::NewTabBehavior).after_line(),
                branch("Automatic payload positions", Branch::AutoPlace),
                branch("Attack results", Branch::AttackResults).after_line(),
                item(
                    "Configure predefined payload lists",
                    M::Settings(settings::Event::PickIntruderListsDir),
                )
                .after_line(),
                item(
                    "Close attack results preferences",
                    settings::Page::Intruder.open(),
                ),
                item(
                    "Show Intruder",
                    M::Tool(tools::Event::Review(tools::intruder::Event::Results(false))),
                )
                .after_line(),
                item(
                    "New Intruder tab",
                    M::Tool(tools::Event::Review(tools::intruder::Event::New)),
                ),
                item(
                    "Saved results",
                    M::Tool(tools::Event::Review(tools::intruder::Event::Results(true))),
                ),
                item("Open results CSV", M::File(F::Results)),
                item("Export results to CSV", M::File(F::ExportResults)),
            ],
            3 => vec![
                item("Show Repeater", M::Select(Tab::Repeater)),
                item("Send Repeater request", M::DraftAction(drafts::Event::Send)).after_line(),
                item("Cancel", M::DraftAction(drafts::Event::Cancel)),
                item(
                    "Send all tabs in sequence (separate connections)",
                    M::DraftAction(drafts::Event::SendAll { parallel: false }),
                )
                .after_line(),
                item(
                    "Send all tabs in parallel",
                    M::DraftAction(drafts::Event::SendAll { parallel: true }),
                ),
                item(
                    "Save Repeater tab history",
                    M::DraftAction(drafts::Event::ExportHistory),
                )
                .after_line(),
                item("New HTTP tab", M::NewDraft(String::new())).after_line(),
                item(
                    "New WebSocket tab",
                    M::DraftAction(drafts::Event::Strip(drafts::Command::NewSocket)),
                ),
                item("Reopen closed tab", M::DraftAction(drafts::Event::Reopen)),
                item("Repeater settings", settings::Page::Repeater.open()).after_line(),
            ],
            4 => {
                let mut entries = vec![item(
                    "Restore default tab layout",
                    M::Dock(dock::Event::Restore),
                )];
                let mut tabs = Tab::ALL;
                tabs.sort_by_key(|t| t.label());
                entries.extend(tabs.map(|t| item(t.label(), M::Select(t))));
                entries[1].separator = true;
                entries.push(branch("Text size", Branch::Size).after_line());
                entries
            }
            5 => vec![item("Compare site maps", M::CompareMaps)],
            _ => vec![
                item(
                    "Reference documentation",
                    M::Resource(Resource::Documentation),
                ),
                item("Getting started", M::Help(help::Event::Guide)),
                item("Using Kibo", M::Go(Tab::Discover, 0)),
                item("Support Center", M::Resource(Resource::Issues)).after_line(),
                item("Release notes", M::Resource(Resource::Releases)),
                item("Upstream issue tracker", M::Resource(Resource::NewIssue)),
                item("Diagnostics", help::open(H::Diagnostics)),
                item("Health check for Kibo's browser", help::open(H::Health)),
                item("About", M::Toggle(Popup::About)).after_line(),
                item("Upstream releases", M::Resource(Resource::Latest)),
                item("Clean Kibo from computer", help::open(H::Clean)),
            ],
        }
    }

    fn key(mut self, app: &App, key: Named) -> M {
        use Named::*;
        let entries = self.items();
        let branch = self.row.and_then(|row| entries[row].branch);
        let children = branch
            .filter(|_| self.child.is_some())
            .map(|b| b.items(app));
        let items = children.as_ref().unwrap_or(&entries);
        let selected = if children.is_some() {
            &mut self.child
        } else {
            &mut self.row
        };
        let count = items.len();
        match key {
            ArrowDown => *selected = Some(selected.map_or(0, |i| (i + 1) % count)),
            ArrowUp => *selected = Some((selected.unwrap_or(0) + count - 1) % count),
            Home => *selected = Some(0),
            End => *selected = Some(count - 1),
            Escape | ArrowLeft if children.is_some() => self.child = None,
            Escape | F10 => return M::Dismiss,
            Enter | Space | ArrowRight if branch.is_some() && children.is_none() => {
                self.child = Some(0)
            }
            ArrowLeft | ArrowRight => {
                let delta = if key == ArrowLeft {
                    HEADINGS.len() - 1
                } else {
                    1
                };
                self = Self::new((self.index + delta) % HEADINGS.len());
                self.row = Some(0);
            }
            Enter | Space => {
                if let Some(i) = *selected {
                    return items[i].action.clone();
                } else {
                    self.row = Some(0);
                }
            }
            _ => return M::Ignore,
        }
        M::MenuFocus(self)
    }

    fn panel(self, app: &App, items: Vec<Item>, nested: bool, width: f32) -> View<'_> {
        let mut list = column![].width(width);
        for (i, entry) in items.into_iter().enumerate() {
            if entry.separator {
                list = list.push(hline());
            }
            let focus = if nested {
                Self {
                    child: Some(i),
                    ..self
                }
            } else {
                Self {
                    row: Some(i),
                    child: entry.branch.map(|_| 0),
                    ..self
                }
            };
            let mut line = row![label(entry.name.clone()), space().width(Fill)]
                .align_y(Center)
                .spacing(6);
            let shortcut = entry.shortcut(app);
            if entry.branch.is_some() {
                line = line.push(label("›").size(16));
            } else if !shortcut.is_empty() {
                line = line.push(label(crate::platform::shortcut(shortcut)).size(12));
            } else if matches!(entry.action, M::Scale(z) if z == app.settings.store.current.zoom)
                && entry.name.ends_with('%')
            {
                line = line.push(label("✓"));
            } else if matches!(
                entry.action,
                M::Project(projects::Event::SwitchRecent(idx))
                    if app.projects.is_current_recent(idx)
            ) || matches!(
                entry.action,
                M::Settings(settings::Event::Change(settings::Change::IntruderNewTab(v)))
                    if v == app.settings.store.current.intruder_new_tab
            ) || matches!(
                entry.action,
                M::Settings(settings::Event::Change(settings::Change::IntruderAutoPlace(v)))
                    if v == app.settings.store.current.intruder_auto_place_append
            ) {
                line = line.push(label("✓"));
            }
            let current = if nested { self.child } else { self.row };
            let bg = if current == Some(i) { SELECTED } else { CLEAR };
            let action = if entry.branch.is_some() {
                M::MenuFocus(focus)
            } else {
                entry.action
            };
            let button = control(container(line).center_y(Fill), action, bg)
                .width(Fill)
                .height(ROW)
                .padding([0, 10]);
            list = list.push(mouse_area(button).on_enter(M::MenuFocus(focus)));
        }
        opaque(container(list).padding(PAD).style(|theme| {
            container::Style {
                background: Some(surface(theme, WHITE).into()),
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(4),
                ..Default::default()
            }
        }))
    }

    pub(super) fn overlay(self, app: &App) -> View<'_> {
        let x = LEFT + HEADINGS[..self.index].iter().map(|(_, w)| *w).sum::<f32>();
        let width = if self.index == 6 { 280. } else { 236. };
        let entries = self.items();
        let nested = self.row.zip(self.child).and_then(|(row, _)| {
            let child = entries[row].branch?.items(app);
            let split = entries[..=row].iter().filter(|e| e.separator).count() as f32;
            let height = ROW * child.len() as f32
                + 2. * PAD
                + child.iter().filter(|e| e.separator).count() as f32;
            let y = (TOP + ROW * row as f32 + split).min(app.height / app.zoom - height - 4.);
            let w = 220.;
            let right = x + width + 2. * PAD - 1.;
            let start = if right + w + 2. * PAD > app.width / app.zoom {
                x - w - 2. * PAD + 1.
            } else {
                right
            };
            Some(pin(self.panel(app, child, true, w)).x(start).y(y))
        });
        let mut panels = stack![
            column![
                space().height(TOP),
                opaque(
                    mouse_area(space().width(Fill).height(Fill))
                        .on_press(M::Dismiss)
                        .on_right_press(M::Dismiss)
                )
            ],
            pin(self.panel(app, entries, false, width)).x(x).y(TOP)
        ];
        if let Some(child) = nested {
            panels = panels.push(child);
        }
        panels.into()
    }
}

impl App {
    pub(super) fn menu_bar(&self) -> View<'_> {
        let logo = container(app_logo(16))
            .width(LEFT)
            .padding(iced::Padding::ZERO.left(9));
        let mut bar = row![logo].align_y(Center).height(TOP).width(Fill);
        for (index, (name, width)) in HEADINGS.into_iter().enumerate() {
            let state = Menu::new(index);
            let active = matches!(self.popup, Some(Popup::Menu(menu)) if menu.index == index);
            let action = if active {
                M::Dismiss
            } else {
                M::Toggle(Popup::Menu(state))
            };
            let button = control(
                container(label(name)).center(Fill),
                action,
                if active { SELECTED } else { CLEAR },
            )
            .width(width)
            .height(TOP)
            .padding(0);
            let mut area = mouse_area(button);
            if !active && matches!(self.popup, Some(Popup::Menu(_))) {
                area = area.on_enter(M::MenuFocus(state));
            }
            bar = bar.push(area);
        }
        if self.settings.merged_title() {
            let controls = [
                ("—", Window::Minimize),
                ("□", Window::Maximize),
                ("×", Window::Exit),
            ];
            bar = bar.push(self.title_area(WINDOW_BUTTON * controls.len() as f32));
            for (symbol, action) in controls {
                bar = bar.push(
                    control(
                        container(label(symbol).size(16)).center(WINDOW_BUTTON),
                        M::Window(action),
                        CLEAR,
                    )
                    .padding(0),
                );
            }
        }
        paper(bar, BG).width(Fill).into()
    }

    fn title_area(&self, controls_width: f32) -> View<'_> {
        let width = self.width / self.zoom;
        let menu_width = LEFT + HEADINGS.iter().map(|(_, w)| w).sum::<f32>();
        let title = if width >= 960. {
            self.title()
        } else if self.projects.welcome {
            "Kibo".to_owned()
        } else {
            format!("{}{}", self.name, if self.dirty { " *" } else { "" })
        };

        // Balance the wider menu on large windows. Give that space back to
        // the title as the window narrows, keeping both sides clickable.
        const GAP: f32 = 12.;
        const TITLE_SPACE: f32 = 300.;
        let available = width - menu_width - controls_width;
        let balance = (available - TITLE_SPACE).clamp(0., menu_width - controls_width);
        let caption = container(label(title).wrapping(text::Wrapping::None))
            .center_x(Fill)
            .center_y(TOP)
            .clip(true);
        let area = container(caption)
            .width(Fill)
            .padding(iced::Padding::ZERO.left(GAP).right(GAP + balance));
        mouse_area(area)
            .on_press(M::Window(Window::Drag))
            .on_double_click(M::Window(Window::Maximize))
            .into()
    }

    pub(super) fn menu_key(&self, event: &keyboard::Event) -> Option<M> {
        if let keyboard::Event::KeyPressed {
            key: Key::Named(key),
            modifiers,
            ..
        } = event
            && modifiers.is_empty()
        {
            if let Some(Popup::Menu(menu)) = self.popup {
                return Some(menu.key(self, *key));
            }
            if *key == Named::F10 && self.popup.is_none() && !self.projects.welcome {
                return Some(M::Toggle(Popup::Menu(Menu {
                    row: Some(0),
                    ..Menu::new(0)
                })));
            }
        }
        matches!(self.popup, Some(Popup::Menu(_))).then_some(M::Ignore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn engagement_opens_the_local_site_map_wizard() {
        let mut app = App::default();
        let index = HEADINGS.iter().position(|h| h.0 == "Engagement").unwrap();
        let mut menu = Menu::new(index);
        menu.row = menu
            .items()
            .iter()
            .position(|i| i.name == "Compare site maps");
        let _ = app.update(M::Toggle(Popup::Menu(menu)));
        let _ = app.update(menu.key(&app, Named::Enter));
        assert!(app.popup.is_none());
        assert_eq!(app.map_windows.len(), 1);
        assert_eq!(
            app.map_windows.values().next().unwrap().title(),
            "Compare site maps"
        );
    }

    #[test]
    fn shortcuts_match_reassigned_keys_and_only_show_available_scale_keys() {
        let mut app = App::default();
        let sizes = Branch::Size.items(&app);
        let proxy = item("Proxy", M::Select(Tab::Proxy));
        assert_eq!(proxy.shortcut(&app), "Ctrl+Shift+P");
        assert_eq!(sizes[0].shortcut(&app), "");
        assert_eq!(sizes[1].shortcut(&app), "");
        assert_eq!(sizes[2].shortcut(&app), "Ctrl+0");
        let bindings = &mut app.settings.store.current.hotkeys;
        bindings.assign(bindings.bound("Ctrl+Shift+P").unwrap(), "Ctrl+0".into());
        bindings.assign(bindings.bound("Ctrl+Equals").unwrap(), String::new());
        assert_eq!(proxy.shortcut(&app), "Ctrl+0");
        assert_eq!(sizes[0].shortcut(&app), "Ctrl+=");
        assert_eq!(sizes[2].shortcut(&app), "");
    }

    #[test]
    fn project_menu_exposes_switch_project_branch_with_recent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("client-a").join("engagement.osrust");
        let second = dir.path().join("client-b").join("engagement.osrust");
        std::fs::create_dir_all(first.parent().unwrap()).unwrap();
        std::fs::create_dir_all(second.parent().unwrap()).unwrap();
        Project::default().create(&first).unwrap();
        Project::default().create(&second).unwrap();

        let mut app = App::default();
        let index = HEADINGS.iter().position(|h| h.0 == "Project").unwrap();
        let menu = Menu::new(index);
        assert!(menu.items().iter().any(|i| i.name == "Switch project"));

        let empty_items = Branch::SwitchProject.items(&app);
        assert_eq!(empty_items[0].name, "(No recent projects)");
        assert_eq!(empty_items[1].name, "Open project chooser…");

        app.projects.record(&first);
        app.projects.record(&second);
        let items = Branch::SwitchProject.items(&app);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "engagement (client-b)");
        assert_eq!(items[1].name, "engagement (client-a)");
        assert_eq!(items[2].name, "Open project chooser…");
        assert!(app.projects.is_current_recent(0));
        assert!(!app.projects.is_current_recent(1));
    }
}
