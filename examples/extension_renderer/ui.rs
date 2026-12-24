use crate::{
    App, Message as M, Panel, Route,
    interaction::Edit,
    schema::{Grid, Node, PAGE_SIZE, Role},
};
use iced::{
    Center, Color, Element, Fill, Font, Theme, border, color, font, theme,
    widget::{
        button, checkbox, column, container, keyed_column, markdown, progress_bar, row, rule,
        scrollable, space, table, text, text_input,
    },
};

#[cfg(windows)]
pub const FACE: Font = Font::with_name("Segoe UI");
#[cfg(not(windows))]
pub const FACE: Font = Font::DEFAULT;
const BOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..FACE
};
type View<'a> = Element<'a, M>;

fn nav(label: &str, selected: bool, message: M) -> View<'_> {
    let underline = container(space().height(3).width(Fill)).style(move |t: &Theme| {
        container::background(if selected {
            t.palette().primary
        } else {
            Color::TRANSPARENT
        })
    });
    button(
        column![
            container(
                text(label)
                    .size(15)
                    .font(if selected { BOLD } else { FACE })
            )
            .padding([8, 14]),
            underline
        ]
        .width(iced::Shrink),
    )
    .style(move |t, status| button::Style {
        text_color: t.palette().text,
        background: (selected || status == button::Status::Hovered)
            .then_some(t.extended_palette().background.weak.color.into()),
        ..Default::default()
    })
    .padding(0)
    .on_press(message)
    .into()
}

fn surface(theme: &Theme) -> container::Style {
    let dark = theme.extended_palette().is_dark;
    container::Style {
        background: Some(if dark { color!(0x27231f) } else { Color::WHITE }.into()),
        border: border::rounded(6).width(1).color(if dark {
            color!(0x49423c)
        } else {
            color!(0xd6cec2)
        }),
        ..Default::default()
    }
}

fn secondary(label: &str) -> iced::widget::Button<'_, M> {
    button(text(label).size(14))
        .style(button::subtle)
        .padding([6, 12])
}

impl App {
    pub fn theme(&self) -> Theme {
        Theme::custom(
            "Kibo",
            if self.dark {
                theme::Palette {
                    background: color!(0x1f1c19),
                    text: color!(0xe8e2d8),
                    primary: color!(0xeedec5),
                    ..theme::Palette::DARK
                }
            } else {
                theme::Palette {
                    background: color!(0xfaf8f4),
                    text: color!(0x241c16),
                    primary: color!(0x4a3321),
                    ..theme::Palette::LIGHT
                }
            },
        )
    }

    pub fn view(&self) -> View<'_> {
        let loading = self.pending.is_some_and(|l| !l.automatic);
        let header = row![
            text("Kibo").font(BOLD).size(20),
            text("/   Extension views").size(15),
            space().width(Fill),
            secondary(if self.dark { "Light" } else { "Dark" }).on_press(M::Theme),
            button(text(if loading { "Loading…" } else { "Load folder" }).size(14))
                .padding([7, 14])
                .on_press_maybe((!loading).then_some(M::Pick))
        ]
        .spacing(12)
        .align_y(Center);
        let tabs = self.panels.iter().fold(
            row![nav("Extensions", self.active.is_none(), M::Manage)],
            |r, p| {
                let gen_id = p.route.generation;
                r.push(nav(
                    &p.manifest.tab.title,
                    self.active == Some(gen_id),
                    M::Open(gen_id),
                ))
            },
        );
        let page = match self.current() {
            Some(panel) => self.panel(panel),
            None => self.manager(),
        };
        let mut content = column![
            container(header).padding([10, 20]),
            container(tabs.wrap()).padding([0, 8]),
            rule::horizontal(1)
        ];
        if let Some(e) = &self.error {
            content = content.push(
                container(
                    text(e.chars().take(240).collect::<String>())
                        .style(text::danger)
                        .size(14),
                )
                .padding([6, 20]),
            );
        }
        let footer = row![
            text(if self.notice.is_empty() {
                "Local preview · No extension code runs"
            } else {
                &self.notice
            })
            .size(13),
            space().width(Fill),
            checkbox(self.watch)
                .label("Auto preview")
                .size(16)
                .text_size(14)
                .on_toggle(M::Watch)
        ]
        .spacing(10)
        .align_y(Center);
        content
            .push(page)
            .push(rule::horizontal(1))
            .push(container(footer).padding([10, 20]))
            .into()
    }

    fn manager(&self) -> View<'_> {
        let mut body = column![
            text("Extension folders").font(BOLD).size(24),
            text("Select a folder with a views manifest. Only manifest.json is read.").size(15),
        ]
        .spacing(12);
        if self.panels.is_empty() {
            body = body
                .push(rule::horizontal(1))
                .push(text("No extensions loaded.").size(16));
        }
        for panel in &self.panels {
            let m = &panel.manifest;
            let generation = panel.route.generation;
            let actions = row![
                secondary("Open").on_press(M::Open(generation)),
                secondary("Reload")
                    .on_press_maybe(self.pending.is_none().then_some(M::Reload(generation))),
                secondary("Remove").on_press(M::Remove(generation))
            ]
            .spacing(6);
            let info = column![
                text(format!("{}   ·   v{}", m.name, m.version))
                    .font(BOLD)
                    .size(17),
                text(format!("{}   /   {} views", m.id, m.tab.views.len())).size(14),
                text(panel.path.display().to_string()).size(13),
            ]
            .width(Fill)
            .spacing(4);
            let panel: View<'_> = if self.width < 720. {
                column![info, actions].spacing(6).into()
            } else {
                row![info, actions].align_y(Center).spacing(12).into()
            };
            body = body.push(container(panel).padding(14).width(Fill).style(surface));
        }
        scrollable(body.padding(22).width(Fill)).height(Fill).into()
    }

    fn panel<'a>(&'a self, p: &'a Panel) -> View<'a> {
        let views = &p.manifest.tab.views;
        let route = p.route;
        let top = views.iter().enumerate().fold(row![], |r, (i, page)| {
            r.push(nav(&page.title, i == route.page, M::Page(route, i)))
        });
        let root = &views[route.page].root;
        let renderer = Render {
            root,
            route,
            theme: self.theme(),
        };
        let content = renderer.node(root, self.width - 48.);
        let page: View<'_> = scrollable(container(content).width(Fill).padding([18, 24]))
            .id("view-body")
            .height(Fill)
            .into();
        let body = keyed_column([((route.generation, route.page), page)])
            .width(Fill)
            .height(Fill);
        let tools = row![
            top.width(Fill).wrap(),
            secondary("Reload").on_press_maybe(
                (!self.pending.is_some_and(|l| !l.automatic))
                    .then_some(M::Reload(route.generation))
            )
        ]
        .align_y(Center);
        column![container(tools).padding([3, 10]), rule::horizontal(1), body]
            .height(Fill)
            .into()
    }
}

struct Render<'a> {
    root: &'a Node,
    route: Route,
    theme: Theme,
}

impl<'a> Render<'a> {
    fn stack(&self, children: &'a [Node], width: f32) -> View<'a> {
        let items = children
            .iter()
            .enumerate()
            .filter(|(_, child)| child.visible(self.root))
            .map(|(i, child)| (i, self.node(child, width)));
        keyed_column(items).width(Fill).spacing(12).into()
    }

    fn node(&self, node: &'a Node, width: f32) -> View<'a> {
        use Node::*;
        let route = self.route;
        let width = width.max(1.);
        match node {
            Column { children } => self.stack(children, width),
            Row { children } => {
                let visible: Vec<_> = children
                    .iter()
                    .filter(|child| child.visible(self.root))
                    .collect();
                if visible.is_empty() {
                    space().into()
                } else {
                    row(visible.into_iter().map(|child| self.node(child, width)))
                        .spacing(10)
                        .align_y(Center)
                        .wrap()
                        .into()
                }
            }
            Split { children } => {
                let visible: Vec<_> = children
                    .iter()
                    .filter(|child| child.visible(self.root))
                    .collect();
                match (width >= 680., visible.as_slice()) {
                    (_, []) => space().into(),
                    (_, [only]) => self.node(only, width),
                    (true, [left, right, ..]) => row([
                        container(self.node(left, (width - 16.) / 2.))
                            .width(Fill)
                            .into(),
                        container(self.node(right, (width - 16.) / 2.))
                            .width(Fill)
                            .into(),
                    ])
                    .spacing(16)
                    .into(),
                    (false, _) => self.stack(children, width),
                }
            }
            Panel { title, children } => container(
                column![
                    text(title).font(BOLD).size(18),
                    rule::horizontal(1),
                    self.stack(children, width - 32.)
                ]
                .spacing(12),
            )
            .padding(16)
            .style(surface)
            .width(Fill)
            .into(),
            When { children, .. } if node.visible(self.root) => self.stack(children, width),
            When { .. } => space().into(),
            Text { value, style } => match style {
                Role::Heading => text(value).font(BOLD).size(25).into(),
                Role::Body => text(value).size(16).into(),
                Role::Caption => text(value)
                    .size(14)
                    .color(if self.theme.extended_palette().is_dark {
                        color!(0xc8bfb3)
                    } else {
                        color!(0x60564e)
                    })
                    .into(),
            },
            Divider {} => rule::horizontal(1).into(),
            Markdown { items, .. } => self.markdown(items),
            Preview { target } => match self.root.find(target) {
                Some(Input { preview, .. }) if !preview.is_empty() => self.markdown(preview),
                Some(Input { value, .. }) if !value.is_empty() => text(value).size(16).into(),
                _ => text("Type a note to see a preview.").size(14).into(),
            },
            Select {
                id,
                label,
                options,
                value,
            } => column![
                text(label).font(BOLD).size(14),
                iced::widget::pick_list(options.as_slice(), Some(value), move |next| M::Edit(
                    route,
                    id.clone(),
                    Edit::Select(next)
                ))
                .text_size(15)
                .padding(8)
            ]
            .spacing(5)
            .into(),
            Button { id, label, .. } => button(text(label).size(15))
                .padding([7, 14])
                .on_press(M::Edit(route, id.clone(), Edit::Press))
                .into(),
            Checkbox { id, label, checked } => checkbox(*checked)
                .label(label.as_str())
                .size(18)
                .text_size(15)
                .on_toggle(move |set| M::Edit(route, id.clone(), Edit::Check(set)))
                .into(),
            Input {
                id, label, value, ..
            } => column![
                text(label).font(BOLD).size(14),
                text_input("", value)
                    .size(15)
                    .padding(9)
                    .on_input(move |s| M::Edit(route, id.clone(), Edit::Type(s)))
            ]
            .spacing(5)
            .into(),
            Number {
                label, value, max, ..
            } => column![
                text(label).size(15),
                row![
                    text(value.to_string()).font(BOLD).size(34),
                    text(format!("of {max}")).size(16)
                ]
                .align_y(Center)
                .spacing(10)
            ]
            .spacing(3)
            .into(),
            Progress { target } => {
                if let Some(Number { value, max, .. }) = self.root.find(target) {
                    progress_bar(0.0..=*max as f32, *value as f32)
                        .length(Fill)
                        .girth(8)
                        .into()
                } else {
                    space().into()
                }
            }
            Table {
                id,
                columns,
                rows,
                state,
            } => self.grid(id, columns, rows, state, width),
        }
    }

    fn markdown(&self, items: &'a [markdown::Item]) -> View<'a> {
        let mut settings = markdown::Settings::with_text_size(16, &self.theme);
        settings.style.font = FACE;
        settings.h1_size = 26.into();
        settings.h2_size = 22.into();
        settings.h3_size = 18.into();
        settings.spacing = 9.into();
        settings.code_size = 14.into();
        markdown::view(items, settings).map(|_| M::LinkBlocked)
    }

    fn grid(
        &self,
        id: &'a str,
        columns: &'a [String],
        rows: &'a [Vec<String>],
        state: &'a Grid,
        width: f32,
    ) -> View<'a> {
        let route = self.route;
        let message = move |edit| M::Edit(route, id.to_owned(), edit);
        let filtered = state.matches(rows);
        let count = filtered.len();
        let pages = count.div_ceil(PAGE_SIZE).max(1);
        let page = state.page.min(pages - 1);
        let cols = columns.iter().enumerate().map(|(i, name)| {
            let caption = match state.sort {
                Some((index, descending)) if index == i => {
                    format!("{name} {}", if descending { "↓" } else { "↑" })
                }
                _ => name.clone(),
            };
            let heading = button(text(caption).font(BOLD).size(15))
                .on_press(message(Edit::Sort(i)))
                .padding([3, 0])
                .style(button::text);
            table::column(heading, move |cells: &'a [String]| {
                text(cells[i].as_str()).size(15)
            })
            .width(Fill)
        });
        let visible = filtered.into_iter().skip(page * PAGE_SIZE).take(PAGE_SIZE);
        let table = table::table(cols, visible)
            .padding_x(12)
            .padding_y(9)
            .separator_y(1)
            .width(Fill);
        let min_width = columns.len() as f32 * 146.;
        let data: View<'_> = if width < min_width {
            scrollable(container(table).width(min_width).padding([0, 10]))
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new(),
                ))
                .width(Fill)
                .into()
        } else {
            table.into()
        };
        let search = row![
            container(
                text_input("Filter rows", &state.query)
                    .size(15)
                    .padding(8)
                    .on_input(move |s| message(Edit::Filter(s)))
            )
            .max_width(320)
            .width(Fill),
            space().width(Fill),
            text(format!("{count} of {} rows", rows.len())).size(14)
        ]
        .spacing(12)
        .align_y(Center);
        let mut content = column![search, container(data).width(Fill).style(surface)].spacing(12);
        if count == 0 {
            content = content.push(text("No matching rows.").size(15));
        }
        content
            .push(
                row![
                    text(format!("Page {} of {pages}", page + 1)).size(14),
                    space().width(Fill),
                    secondary("Previous page")
                        .on_press_maybe(page.checked_sub(1).map(|p| message(Edit::Page(p)))),
                    secondary("Next page")
                        .on_press_maybe((page + 1 < pages).then(|| message(Edit::Page(page + 1))))
                ]
                .spacing(8)
                .align_y(Center),
            )
            .into()
    }
}
