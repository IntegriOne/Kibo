use super::*;
use Event as E;
use iced::widget::column;

const HELP: [&str; 5] = [
    "Use Add to select an extension folder. You can search the list, change its order, or remove a folder. This list lasts until you close Kibo. Removing a row leaves the folder on disk.",
    "The store is empty. You can add a local folder from Installed. Kibo does not contact a marketplace or download extensions.",
    "Browse the parts of the extension interface here. A public SDK is not available yet.",
    "There are no custom checks in this workspace. Creating, importing and running checks is unavailable.",
    "The script library is empty. Creating, importing and running scripts is unavailable.",
];

pub(super) fn page_title(
    page: usize,
    heading: &'static str,
    summary: &'static str,
) -> View<'static> {
    let mut bar = row![
        column![title(heading), label(summary)]
            .spacing(5)
            .width(Fill)
    ]
    .spacing(10);
    if page == 2 {
        bar = bar.push(action("Download starter project", None).width(187));
    }
    bar.push(help(page)).into()
}

fn read_only<'a>(placeholder: &str, value: &str) -> TextInput<'a, M> {
    text_input(placeholder, value)
        .size(13)
        .padding([4, 7])
        .style(|theme: &iced::Theme, _| {
            let ink = theme.palette().text;
            text_input::Style {
                background: surface(theme, WHITE).into(),
                border: iced::Border::default()
                    .width(1)
                    .rounded(3)
                    .color(surface(theme, LINE)),
                value: ink,
                icon: ink,
                placeholder: ink.scale_alpha(0.7),
                selection: surface(theme, SELECTED),
            }
        })
}

fn folder_field(path: Option<&Path>, picker: Picker) -> View<'_> {
    let value = path.map(|p| p.to_string_lossy());
    row![
        read_only("Choose a folder", value.as_deref().unwrap_or("")).width(Fill),
        btn("Select folder…", send(E::Browse(picker))),
    ]
    .spacing(8)
    .align_y(Center)
    .into()
}

fn empty_table(cols: &[(&'static str, u16)]) -> View<'static> {
    framed(column![header(cols), hline(), space().height(Fill)])
}

fn filter_bar(store: bool) -> View<'static> {
    let filter = if store {
        action("Filter", None).width(66)
    } else {
        action("Filter settings", None).width(119)
    };
    let mut bar = row![filter, read_only("Search", "").width(Fill)];
    if store {
        bar = bar.push(help(1));
    }
    bar.push(action("⋮", None).width(26))
        .spacing(6)
        .align_y(Center)
        .into()
}

pub(super) fn split<'a>(
    width: f32,
    left: impl Into<View<'a>>,
    right: impl Into<View<'a>>,
) -> View<'a> {
    let left = container(left).width(width).height(Fill);
    let right = container(right).width(Fill).height(Fill);
    row![left, vline(), right].spacing(8).height(Fill).into()
}

impl State {
    pub(crate) fn dialog(&self, dialog: Dialog) -> View<'_> {
        match dialog {
            Dialog::SearchOptions => self.reference.options(),
            Dialog::Help(page) => column![
                title(PAGES.get(page).copied().unwrap_or("Extensions")),
                hline(),
                label(HELP.get(page).copied().unwrap_or("")),
                row![space().width(Fill), primary("OK", M::Dismiss)]
            ]
            .spacing(14)
            .width(420)
            .into(),
            Dialog::Add => {
                let duplicate = self
                    .draft
                    .as_ref()
                    .is_some_and(|path| self.folders.contains(path));
                let confirm = if duplicate {
                    "Show in list"
                } else {
                    "Add folder"
                };
                let submit = if self.draft.is_some() {
                    primary(confirm, send(E::Confirm))
                } else {
                    action(confirm, None).width(108)
                };
                let note = if duplicate {
                    "This folder is already in the list."
                } else {
                    "This adds the folder to the list for this session. No code will run."
                };
                column![
                    title("Load extension").size(17),
                    hline(),
                    title("Extension details"),
                    label("Extension folder"),
                    folder_field(self.draft.as_deref(), Picker::Extension),
                    muted(note),
                    hline(),
                    title("Standard output and error"),
                    row![muted("○"), muted("Output to system console")].spacing(8),
                    row![
                        muted("○"),
                        muted("Save to file"),
                        read_only("Output file", ""),
                        action("Select file…", None).width(98)
                    ]
                    .align_y(Center)
                    .spacing(8),
                    row![muted("○"), muted("Show in UI")].spacing(8),
                    muted("Output options are unavailable while extensions are inactive."),
                    row![space().width(Fill), btn("Cancel", M::Dismiss), submit]
                        .spacing(8)
                        .align_y(Center),
                ]
                .width(520)
                .spacing(10)
                .into()
            }
        }
    }

    pub(super) fn store(&self, width: f32) -> View<'_> {
        let left = column![
            filter_bar(true),
            empty_table(&[("Name", 19), ("Author", 15), ("Installed", 9)]),
        ]
        .spacing(8);
        let right = container(
            column![
                glyph("\u{e719}", "◇", 40.).tone(ACCENT),
                title("Extension store").size(18),
                muted("No extensions are available in the store."),
                btn("Add from folder…", send(E::Add)),
            ]
            .spacing(12)
            .align_x(Center),
        )
        .center(Fill);
        paper(split(420_f32.min(width * 0.45), left, right), BG)
            .padding(12)
            .into()
    }

    pub(super) fn library(&self, page: usize, width: f32) -> View<'_> {
        let checks = page == 3;
        let (name, summary, empty) = if checks {
            (
                "Custom scan checks",
                "Manage your custom checks.",
                "No custom checks",
            )
        } else {
            (
                "Script library",
                "Manage your saved scripts.",
                "No scripts in your library",
            )
        };
        let columns: &[(&str, u16)] = if checks {
            &[("Enabled", 8), ("Name", 22), ("Date last modified", 15)]
        } else {
            &[
                ("Name", 14),
                ("Function", 11),
                ("Location", 12),
                ("Date last modified", 16),
            ]
        };
        let mut tools = row![
            action("New", None).width(86),
            action("Import", None).width(82),
            space().width(7)
        ]
        .spacing(6)
        .align_y(Center);
        for (icon, fallback, caption) in [
            ("\u{e70f}", "✎", "Edit"),
            ("\u{e8c8}", "⧉", "Duplicate"),
            ("\u{e8a7}", "↗", "Export"),
            ("\u{e74d}", "×", "Delete"),
        ] {
            tools = tools.push(tooltip(
                container(glyph(icon, fallback, 15.).tone(MUTED)).center(24),
                paper(label(caption), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        let left = column![tools, filter_bar(false), empty_table(columns)].spacing(9);
        let right = container(
            column![
                glyph("\u{e945}", "ϟ", 48.).tone(ACCENT),
                title(empty).size(18),
                muted("Creation and import are unavailable.").center(),
                row![
                    btn(
                        "Learn more",
                        M::Toggle(Popup::Extension(Dialog::Help(page)))
                    ),
                    action(if checks { "New check" } else { "New script" }, None).width(104),
                ]
                .align_y(Center)
                .spacing(7),
            ]
            .spacing(12)
            .align_x(Center),
        )
        .center(Fill);
        paper(
            column![
                page_title(page, name, summary),
                split(602_f32.min(width * 0.51), left, right)
            ]
            .spacing(18),
            BG,
        )
        .padding(12)
        .into()
    }

    pub(crate) fn settings(&self) -> View<'_> {
        column![
            title("Startup behavior").size(17),
            muted("Startup options are unavailable. The folder list lasts for this session."),
            unavailable("Automatically reload extensions on startup"),
            unavailable("Automatically update installed extensions on startup"),
            hline(),
            title("Load behavior").size(17),
            unavailable("Hide dialog on reload"),
            hline(),
            title("Extension folder").size(17),
            label("Choose where the folder picker opens for this session."),
            folder_field(self.directory.as_deref(), Picker::DefaultDirectory),
            row![
                action(
                    "Reset",
                    self.directory.as_ref().map(|_| send(E::ClearDirectory))
                )
                .width(74),
                btn(
                    "Open Installed",
                    M::Settings(settings::Event::FocusMain(Tab::Extensions, 0))
                ),
            ]
            .spacing(8)
            .align_y(Center),
        ]
        .spacing(12)
        .width(Fill)
        .into()
    }
}
