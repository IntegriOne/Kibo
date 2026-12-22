//! Fixed-width byte editor for archived messages, following HexView.
use super::{M, ORANGE, View};
use crate::{message_view::Matches, widgets::*};
use iced::{
    Center, Fill, Font, Task,
    widget::{column, *},
};

const INPUT: &str = "intercept-hex-byte";
const QUERY: &str = "intercept-hex-query";
const GRID: &str = "intercept-hex-grid";
const COLUMNS: usize = 16;
const HEIGHT: f32 = 24.;
const WIDTH: f32 = 27.;

#[derive(Clone, Debug)]
pub(crate) enum Action {
    Pick(usize),
    Input(String),
    Find(String),
    Next(bool),
    FocusSearch,
    Apply,
    Cancel,
    Undo,
    Redo,
    Scroll(usize, usize),
}

struct Change {
    index: usize,
    before: u8,
    after: u8,
}

// Keep the search term across view changes. Match offsets are rebuilt from
// the current bytes each time the grid opens.
#[derive(Default)]
pub(super) struct History {
    index: usize,
    query: String,
    changes: Vec<Change>,
    position: usize,
}

impl History {
    pub(super) fn invalidate_bytes(&mut self) {
        self.index = 0;
        self.changes.clear();
        self.position = 0;
    }
}

pub(super) struct HexView {
    bytes: Vec<u8>,
    input: String,
    hits: Matches,
    first: usize,
    rows: usize,
    pub(super) history: History,
}

impl HexView {
    pub(super) fn new(bytes: Vec<u8>, saved: &mut History) -> Self {
        let history = std::mem::take(saved);
        let input = format!("{:02x}", bytes[history.index]);
        Self {
            hits: Matches::search_hex(&bytes, &history.query),
            bytes,
            input,
            first: 0,
            rows: 48,
            history,
        }
    }

    fn focus() -> Task<M> {
        operation::focus(INPUT).chain(operation::select_all(INPUT))
    }

    pub(super) fn reveal(&mut self) -> Task<M> {
        Task::batch([self.scroll_to(self.history.index), Self::focus()])
    }

    fn scroll_to(&mut self, index: usize) -> Task<M> {
        self.first = (index / COLUMNS).saturating_sub(2);
        let offset = operation::AbsoluteOffset {
            x: (index % COLUMNS).saturating_sub(6) as f32 * WIDTH,
            y: self.first as f32 * HEIGHT,
        };
        operation::scroll_to(GRID, offset)
    }

    fn select(&mut self, index: usize) {
        self.history.index = index;
        self.input = format!("{:02x}", self.bytes[index]);
    }

    fn value(&self) -> Option<u8> {
        let input = self.input.trim();
        if !(1..=2).contains(&input.len()) || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u8::from_str_radix(input, 16).ok()
    }

    pub(super) fn selected(&self) -> String {
        format!("{:02x}", self.bytes[self.history.index])
    }

    pub(super) fn pending(&self) -> bool {
        self.value() != Some(self.bytes[self.history.index])
    }

    // Commit the old cell before changing selection. Invalid input stays
    // visible for correction and never becomes an undo step.
    fn commit_cell(&mut self) -> Option<bool> {
        let after = self.value()?;
        let index = self.history.index;
        let before = self.bytes[index];
        if after == before {
            return Some(false);
        }
        self.history.changes.truncate(self.history.position);
        self.history.changes.push(Change {
            index,
            before,
            after,
        });
        self.history.position += 1;
        self.bytes[index] = after;
        Some(true)
    }

    pub(super) fn update(&mut self, action: Action) -> (bool, Task<M>) {
        use self::Action::*;
        match action {
            FocusSearch => {
                return (
                    false,
                    operation::focus(QUERY).chain(operation::select_all(QUERY)),
                );
            }
            Find(query) => {
                self.history.query = query;
                self.hits = Matches::search_hex(&self.bytes, &self.history.query);
                return (false, Task::none());
            }
            Next(forward) => {
                // Finding a byte never replaces the value being typed in the edit box.
                let scroll = self
                    .hits
                    .step(forward)
                    .map_or_else(Task::none, |index| self.scroll_to(index));
                return (false, scroll);
            }
            Scroll(first, rows) => {
                self.first = first;
                self.rows = rows;
                return (false, Task::none());
            }
            Input(text) => {
                self.input = text;
                return (false, Task::none());
            }
            Cancel | Undo if self.pending() => {
                self.select(self.history.index);
                return (false, Self::focus());
            }
            Redo if self.pending() => return (false, Self::focus()),
            Apply | Pick(_) => {
                let next = match action {
                    Pick(index) if index >= self.bytes.len() => return (false, Task::none()),
                    Pick(index) => index,
                    _ => self.history.index,
                };
                let Some(changed) = self.commit_cell() else {
                    return (false, Self::focus());
                };
                self.select(next);
                if !changed {
                    return (false, Self::focus());
                }
            }
            Undo if self.history.position > 0 => {
                self.history.position -= 1;
                let change = &self.history.changes[self.history.position];
                self.bytes[change.index] = change.before;
                self.select(change.index);
            }
            Redo if self.history.position < self.history.changes.len() => {
                let change = &self.history.changes[self.history.position];
                self.history.position += 1;
                self.bytes[change.index] = change.after;
                self.select(change.index);
            }
            _ => return (false, Task::none()),
        }
        self.hits = Matches::search_hex(&self.bytes, &self.history.query);
        let task = if matches!(action, Apply | Pick(_)) {
            Self::focus()
        } else {
            self.reveal()
        };
        (true, task)
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn view(&self, event: impl Fn(Action) -> M + Copy + 'static) -> View<'_> {
        let mono = |s: String| label(s).font(Font::MONOSPACE).size(13);
        let pending = self.pending();
        let input = text_input("00", &self.input)
            .id(INPUT)
            .width(48)
            .font(Font::MONOSPACE)
            .on_input(move |value| event(Action::Input(value)))
            .on_submit(event(Action::Apply));
        let bar = row![
            mono(format!("{:08x}", self.history.index)),
            input,
            btn("Apply", event(Action::Apply)),
            pending.then(|| btn("Cancel", event(Action::Cancel))),
            (!pending && self.history.position > 0).then(|| btn("Undo", event(Action::Undo))),
            (!pending && self.history.position < self.history.changes.len())
                .then(|| btn("Redo", event(Action::Redo))),
            pending.then(|| label(if self.value().is_none() {
                "Enter 00–ff"
            } else {
                "Pending byte"
            })
            .size(12)
            .tone(ORANGE)),
        ]
        .spacing(6)
        .padding([4, 8])
        .align_y(Center);

        let mut header = row![space().width(80)].height(HEIGHT).align_y(Center);
        for col in 0..COLUMNS {
            header = header.push(container(mono(format!("{col:x}"))).center_x(WIDTH));
        }
        let count = self.bytes.len().div_ceil(COLUMNS);
        let start = self.first.saturating_sub(3).min(count);
        let end = (self.first + self.rows + 3).min(count);
        let active = self.hits.active.and_then(|i| self.hits.ranges.get(i));
        let hits = &self.hits.ranges;
        let mut next = hits.partition_point(|range| range.end <= start * COLUMNS);
        let mut grid = column![paper(header.push(label("ASCII")), HEAD)];
        grid = grid.push(space().height(start as f32 * HEIGHT));
        for line in start..end {
            let offset = line * COLUMNS;
            let chunk = &self.bytes[offset..(offset + COLUMNS).min(self.bytes.len())];
            let mut cells = row![mono(format!("{offset:08x}")).width(80)]
                .align_y(Center)
                .height(HEIGHT);
            let mut ascii = String::with_capacity(COLUMNS);
            for (col, &byte) in chunk.iter().enumerate() {
                let index = offset + col;
                while hits.get(next).is_some_and(|range| range.end <= index) {
                    next += 1;
                }
                let bg = if active.is_some_and(|range| range.contains(&index)) {
                    iced::Color::from_rgb8(202, 218, 240)
                } else if hits.get(next).is_some_and(|range| range.contains(&index)) {
                    iced::Color::from_rgb8(255, 244, 185)
                } else if index == self.history.index {
                    SELECTED
                } else {
                    CLEAR
                };
                let ink = if index == self.history.index {
                    ACCENT
                } else {
                    INK
                };
                let number = container(mono(format!("{byte:02x}")).tone(ink)).center_x(WIDTH);
                cells = cells.push(control(number, event(Action::Pick(index)), bg).padding(0));
                ascii.push(if (32..=126).contains(&byte) {
                    byte as char
                } else {
                    '.'
                });
            }
            cells = cells.push(space().width((COLUMNS - chunk.len()) as f32 * WIDTH));
            grid = grid.push(cells.push(mono(ascii).width(145)));
        }
        grid = grid.push(space().height((count - end) as f32 * HEIGHT));
        let scroll = scrollable(grid)
            .id(GRID)
            .direction(scrollable::Direction::Both {
                horizontal: Default::default(),
                vertical: Default::default(),
            })
            .on_scroll(move |v| {
                event(Action::Scroll(
                    (v.absolute_offset().y / HEIGHT).floor() as usize,
                    (v.bounds().height / HEIGHT).ceil() as usize + 1,
                ))
            })
            .width(Fill)
            .height(Fill);
        let n = hits.len();
        let suffix = if self.hits.capped { "+" } else { "" };
        let count = if self.hits.invalid {
            "Use hex pairs".to_owned()
        } else if let Some(i) = self.hits.active {
            format!("{} / {n}{suffix}", i + 1)
        } else {
            format!("{n}{suffix} {}", if n == 1 { "match" } else { "matches" })
        };
        let search = row![
            btn("←", event(Action::Next(false))),
            btn("→", event(Action::Next(true))),
            field(
                "Search hex bytes (48 54 54 50)",
                &self.history.query,
                move |s| { event(Action::Find(s)) }
            )
            .id(QUERY)
            .on_submit(event(Action::Next(true))),
            label(count).size(12),
        ]
        .align_y(Center)
        .spacing(5)
        .padding([4, 8]);
        column![bar, hline(), scroll, hline(), search]
            .width(Fill)
            .height(Fill)
            .into()
    }
}
