use super::*;
use iced::{Color, widget::column};
use url::Position;

#[cfg(test)]
#[path = "result_tests.rs"]
mod tests;

const HEIGHT: f32 = 23.;
const HEADERS: [(&str, u16); 5] = [
    ("Host", 26),
    ("Method", 12),
    ("URL", 32),
    ("Status code", 17),
    ("Length", 13),
];
const TYPES: [(State, &str, Color); 4] = [
    (State::Changed, "Modified", Color::from_rgb8(246, 201, 138)),
    (State::Removed, "Deleted", Color::from_rgb8(169, 200, 240)),
    (State::Added, "Added", Color::from_rgb8(243, 231, 140)),
    (State::Unchanged, "Unchanged", WHITE),
];

struct Side {
    rows: Vec<usize>,
    selected: Option<usize>,
    response: bool,
    panes: [Pane; 2],
    height: Option<f32>,
    scroll: f32,
    table: Id,
}
impl Default for Side {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            selected: None,
            response: true,
            panes: [Pane::tabbed(), Pane::tabbed()],
            height: None,
            scroll: 0.,
            table: Id::unique(),
        }
    }
}
pub(crate) struct Comparison {
    data: Arc<Maps>,
    sides: [Side; 2],
    pub(super) size: Size,
    split: Option<f32>,
    counts: [usize; 4],
    sync: bool,
    hide_same: bool,
    active: usize,
    menu: Option<(usize, bool)>,
}

fn route(id: window::Id, side: usize, message: M) -> M {
    let event = match message {
        M::Pane(_, action) => E::Pane(side, action),
        M::Traffic(traffic::Event::Layout(Layout::Single(response))) => E::Response(side, response),
        M::Toggle(Popup::Message(_)) => E::Menu(side, false),
        M::Toggle(Popup::MessageOptions(_)) => E::Menu(side, true),
        _ => return M::Ignore,
    };
    M::Map(id, event)
}
impl Comparison {
    pub(super) fn new(data: Arc<Maps>, prefs: &Preferences) -> Self {
        let mut counts = [0; 4];
        for row in &data.rows {
            counts[row.state as usize] += 1;
        }
        let mut result = Self {
            data,
            sides: Default::default(),
            size: SIZE,
            split: None,
            counts,
            sync: true,
            hide_same: false,
            active: 0,
            menu: None,
        };
        result.filter();
        result.configure(prefs, None);
        result
    }
    fn widths(&self) -> [f32; 2] {
        let width = (self.size.width - split::GAP).max(780.);
        let first = self.split.unwrap_or(width / 2.).clamp(390., width - 390.);
        [first, width - first]
    }
    fn table_height(&self, i: usize) -> f32 {
        let available = (self.size.height - 90.).max(340.);
        self.sides[i]
            .height
            .unwrap_or(available * 0.45)
            .clamp(115., available - 200.)
    }
    fn filter(&mut self) {
        for (i, side) in self.sides.iter_mut().enumerate() {
            side.rows = self
                .data
                .rows
                .iter()
                .enumerate()
                .filter_map(|(row, r)| {
                    (r.indices[i].is_some() && (!self.hide_same || r.state != State::Unchanged))
                        .then_some(row)
                })
                .collect();
            side.selected = None;
            side.scroll = 0.;
        }
        // Keep the initial selection in view, even in the smallest window.
        let first = self.sides[0]
            .rows
            .iter()
            .take(3)
            .copied()
            .find(|&row| self.data.rows[row].state == State::Changed)
            .or_else(|| {
                self.sides[0]
                    .rows
                    .first()
                    .or(self.sides[1].rows.first())
                    .copied()
            });
        if let Some(row) = first {
            self.active = usize::from(self.data.rows[row].indices[0].is_none());
            for i in 0..2 {
                self.sides[i].selected = self.data.rows[row].indices[i].map(|_| row);
            }
        }
    }
    pub(super) fn configure(&mut self, p: &Preferences, old: Option<&Preferences>) {
        for side in &mut self.sides {
            for (i, pane) in side.panes.iter_mut().enumerate() {
                pane.configure(i, p, old);
            }
        }
        let _ = self.refresh();
    }
    pub(super) fn refresh(&mut self) -> Task<M> {
        let mut tasks = Vec::new();
        for (i, width) in self.widths().into_iter().enumerate() {
            let side = &mut self.sides[i];
            let entry = side.selected.and_then(|row| self.data.entry(row, i));
            for (n, pane) in side.panes.iter_mut().enumerate() {
                let raw = entry.map_or("", |e| {
                    if n == 1 {
                        e.response.as_str()
                    } else {
                        e.request.as_str()
                    }
                });
                if pane.sync(side.selected, raw, width) {
                    tasks.push(operation::snap_to(
                        pane.body_id(n == 1),
                        operation::RelativeOffset::START,
                    ));
                }
            }
        }
        Task::batch(tasks)
    }
    fn reveal(&mut self, i: usize) -> Task<M> {
        let height = (self.table_height(i) - 26.).max(HEIGHT);
        let side = &mut self.sides[i];
        if let Some(at) = side
            .selected
            .and_then(|row| side.rows.binary_search(&row).ok())
        {
            let top = at as f32 * HEIGHT;
            if top < side.scroll || top + HEIGHT > side.scroll + height {
                side.scroll = (top - (height - HEIGHT) / 2.)
                    .clamp(0., (side.rows.len() as f32 * HEIGHT - height).max(0.));
            }
        }
        operation::scroll_to(
            side.table.clone(),
            operation::AbsoluteOffset {
                x: 0.,
                y: side.scroll,
            },
        )
    }
    fn select(&mut self, i: usize, row: usize) -> Task<M> {
        if self.sides[i].rows.binary_search(&row).is_err() {
            return Task::none();
        }
        self.active = i;
        self.sides[i].selected = Some(row);
        let mut tasks = vec![self.reveal(i)];
        if self.sync {
            let other = 1 - i;
            self.sides[other].selected = self.data.rows[row].indices[other].map(|_| row);
            tasks.push(self.reveal(other));
        }
        tasks.push(self.refresh());
        Task::batch(tasks)
    }
    pub(super) fn menu_open(&self) -> bool {
        self.menu.is_some()
    }
    pub(super) fn key(&mut self, key: keyboard::Key, mods: keyboard::Modifiers) -> Task<M> {
        use keyboard::{Key, key::Named};
        let i = self.active;
        let side = &self.sides[i];
        if key == Key::Named(Named::Escape) {
            return self.update(E::Dismiss);
        }
        if self.menu.is_some() {
            return Task::none();
        }
        if mods.command()
            && !mods.shift()
            && let Key::Character(k) = key.as_ref()
            && let Some(entry) = side.selected.and_then(|row| self.data.entry(row, i))
        {
            match crate::shortcuts::viewer(k, mods.alt(), side.response, &side.panes, entry) {
                M::Pane(_, action) => return self.update(E::Pane(i, action)),
                M::Copy(s) => return iced::clipboard::write(s),
                _ => {}
            }
        }
        if !mods.command()
            && let Key::Named(direction @ (Named::ArrowDown | Named::ArrowUp)) = key
        {
            let current = side
                .selected
                .and_then(|row| side.rows.binary_search(&row).ok());
            let n = current.map_or(0, |n| {
                if direction == Named::ArrowDown {
                    n + 1
                } else {
                    n.saturating_sub(1)
                }
            });
            if let Some(&row) = side.rows.get(n) {
                return self.select(i, row);
            }
        }
        Task::none()
    }
    pub(super) fn update(&mut self, event: E) -> Task<M> {
        match event {
            E::Select(i, row) if i < 2 => return self.select(i, row),
            E::Sync(on) => {
                self.sync = on;
                if on && let Some(row) = self.sides[self.active].selected {
                    return self.select(self.active, row);
                }
            }
            E::HideSame(on) => {
                self.hide_same = on;
                self.filter();
                return Task::batch([self.refresh(), self.reveal(0), self.reveal(1)]);
            }
            E::Scroll(i, y) if i < 2 => {
                self.sides[i].scroll = if y.is_finite() { y.max(0.) } else { 0. };
            }
            E::Resize(side, value) => {
                if let Some(i) = side {
                    if i >= 2 {
                        return Task::none();
                    }
                    self.sides[i].height = value;
                } else {
                    self.split = value;
                }
                return self.refresh();
            }
            E::Response(i, response) if i < 2 => {
                self.active = i;
                self.sides[i].response = response;
            }
            E::Pane(i, action) if i < 2 => {
                self.active = i;
                let side = &mut self.sides[i];
                let task = side.panes[usize::from(side.response)].handle(side.response, action);
                return Task::batch([task, self.refresh()]);
            }
            E::Menu(i, options) if i < 2 => {
                self.active = i;
                self.menu = Some((i, options));
            }
            E::Dismiss => self.menu = None,
            E::Copy(i, selection) if i < 2 => {
                self.menu = None;
                let side = &self.sides[i];
                if let Some(entry) = side.selected.and_then(|row| self.data.entry(row, i)) {
                    let raw = if side.response {
                        &entry.response
                    } else {
                        &entry.request
                    };
                    let value = if selection {
                        side.panes[usize::from(side.response)].copied(raw)
                    } else {
                        raw
                    };
                    return iced::clipboard::write(value.to_owned());
                }
            }
            _ => {}
        }
        Task::none()
    }

    fn table(&self, id: window::Id, i: usize) -> View<'_> {
        let side = &self.sides[i];
        let height = self.table_height(i);
        let mut rows = column![].width(Fill);
        // Only create widgets for visible rows and a short margin on each side.
        let start = ((side.scroll / HEIGHT) as usize)
            .saturating_sub(8)
            .min(side.rows.len());
        let end = (start + (height / HEIGHT).ceil() as usize + 16).min(side.rows.len());
        if start > 0 {
            rows = rows.push(space().height(start as f32 * HEIGHT));
        }
        for &row in &side.rows[start..end] {
            let state = self.data.rows[row].state;
            let Some(entry) = self.data.entry(row, i) else {
                continue;
            };
            let selected = side.selected == Some(row);
            let target = &entry.url[Position::BeforePath..Position::AfterQuery];
            let status = if entry.status == 0 {
                String::new()
            } else {
                entry.status.to_string()
            };
            let length = if entry.response.is_empty() {
                String::new()
            } else {
                entry.response.len().to_string()
            };
            let line = row![
                cell(entry.origin(), 26, 23),
                cell(&entry.method, 12, 23),
                cell(target, 32, 23),
                cell(status, 17, 23),
                cell(length, 13, 23)
            ];
            rows = rows.push(
                button(line)
                    .on_press(M::Map(id, E::Select(i, row)))
                    .width(Fill)
                    .padding(0)
                    .style(move |theme: &iced::Theme, status| {
                        let hover =
                            matches!(status, button::Status::Hovered | button::Status::Pressed);
                        let bg = if selected || hover {
                            surface(theme, SELECTED)
                        } else {
                            tint(theme, state)
                        };
                        button::Style {
                            background: Some(bg.into()),
                            text_color: theme.palette().text,
                            ..Default::default()
                        }
                    }),
            );
        }
        if end < side.rows.len() {
            rows = rows.push(space().height((side.rows.len() - end) as f32 * HEIGHT));
        }
        if side.rows.is_empty() {
            let message = if self.hide_same
                && !self.data.rows.is_empty()
                && self
                    .data
                    .rows
                    .iter()
                    .all(|row| row.state == State::Unchanged)
            {
                "No differences between site maps"
            } else {
                "No matching items"
            };
            rows = rows.push(container(label(message)).padding(12));
        }
        column![
            header(&HEADERS),
            scrollable(rows)
                .id(side.table.clone())
                .height(Fill)
                .width(Fill)
                .on_scroll(move |v| M::Map(id, E::Scroll(i, v.absolute_offset().y)))
        ]
        .height(height)
        .into()
    }

    fn side(&self, id: window::Id, i: usize, width: f32) -> View<'_> {
        let side = &self.sides[i];
        let heading = row![
            title(format!("Site map {}", i + 1)),
            space().width(Fill),
            label(format!("{} items", side.rows.len()))
        ]
        .align_y(Center);
        let pane = side.panes[usize::from(side.response)]
            .view(
                side.response,
                width,
                Layout::Single(side.response),
                false,
                self.size.height < 670.,
            )
            .map(move |m| route(id, i, m));
        column![
            paper(heading, BG).width(Fill).padding([8, 10]),
            self.table(id, i),
            split::resize_handle(self.table_height(i), true, false, move |value| M::Map(
                id,
                E::Resize(Some(i), value)
            )),
            pane
        ]
        .height(Fill)
        .width(width)
        .into()
    }
    pub(super) fn view(&self, id: window::Id) -> View<'_> {
        let send = move |event| M::Map(id, event);
        let [left, right] = self.widths();
        let mut legend = row![label("Key:")].spacing(10).align_y(Center);
        for (state, name, _) in TYPES {
            let text = label(format!("{name}: {}", self.counts[state as usize]));
            if state == State::Unchanged {
                legend = legend.push(text);
            } else {
                legend = legend.push(container(text).padding([3, 7]).style(
                    move |theme: &iced::Theme| container::Style {
                        background: Some(tint(theme, state).into()),
                        text_color: Some(theme.palette().text),
                        ..Default::default()
                    },
                ));
            }
        }
        legend = legend
            .push(
                checkbox(self.sync)
                    .label("Sync selection")
                    .size(15)
                    .text_size(13)
                    .on_toggle(move |on| send(E::Sync(on))),
            )
            .push(
                checkbox(self.hide_same)
                    .label("Hide unchanged")
                    .size(15)
                    .text_size(13)
                    .on_toggle(move |on| send(E::HideSame(on))),
            );
        let main = column![
            row![
                self.side(id, 0, left),
                split::resize_handle(left, false, false, move |v| send(E::Resize(None, v))),
                self.side(id, 1, right)
            ]
            .height(Fill),
            hline(),
            paper(legend.wrap(), BG).padding([8, 10]).width(Fill)
        ];
        let Some((i, options)) = self.menu else {
            return main.into();
        };
        let side = &self.sides[i];
        let pane = &side.panes[usize::from(side.response)];
        let mut menu = column![
            row![
                title(if options {
                    "Message editor"
                } else if side.response {
                    "Response"
                } else {
                    "Request"
                }),
                space().width(Fill),
                link("×", send(E::Dismiss))
            ]
            .align_y(Center),
            hline()
        ]
        .spacing(10);
        if options {
            menu = menu.push(pane.settings(side.response).map(move |m| route(id, i, m)));
        } else if side.selected.is_some() {
            if pane.selection().is_some() {
                menu = menu.push(btn("Copy selection", send(E::Copy(i, true))));
            }
            menu = menu
                .push(btn("Copy message", send(E::Copy(i, false))))
                .push(btn(
                    "Select all",
                    send(E::Pane(i, message_view::Action::SelectAll)),
                ));
        } else {
            menu = menu.push(label("Select an item to view its message."));
        }
        let panel = paper(paper(menu, WHITE).padding(16).width(320), LINE).padding(1);
        stack![
            main,
            opaque(mouse_area(container(opaque(panel)).center(Fill)).on_press(send(E::Dismiss)))
        ]
        .into()
    }
}

fn tint(theme: &iced::Theme, state: State) -> Color {
    let color = match state {
        State::Changed => TYPES[0].2,
        State::Removed => TYPES[1].2,
        State::Added => TYPES[2].2,
        State::Unchanged => return surface(theme, WHITE),
    };
    if theme.extended_palette().is_dark {
        Color::from_rgb(color.r * 0.36, color.g * 0.36, color.b * 0.36)
    } else {
        color
    }
}
