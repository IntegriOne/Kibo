//! Keep the selected message stable while rows arrive or leave, and only
//! build widgets for the visible part of the queue plus a few rows either side.
use super::*;
use crate::traffic::split::{GAP, resize_handle};
use iced::keyboard::key::Named;
use std::ops::Range;

const TABLE: &str = "intercept-table";
const ROW: f32 = 20.;
const BUFFER: usize = 8;

fn page_rows(height: f32) -> usize {
    (height / ROW).floor().max(1.) as usize
}

type Columns = [(&'static str, u16); 7];
const MIN_WIDTH: u16 = 40;

// Allocate spare pixels proportionally. Carry the fractional remainder across
// columns so the last edge stays flush with the table after zooming or dragging.
fn fit(widths: &mut [u16], available: u16) {
    let free = available.saturating_sub(MIN_WIDTH * widths.len() as u16);
    let spare = |w: u16| u32::from(w.saturating_sub(MIN_WIDTH));
    let total: u32 = widths.iter().copied().map(spare).sum();
    let mut used = 0;
    let mut edge = 0;
    let count = widths.len() as u32;
    for (i, width) in widths.iter_mut().enumerate() {
        used += spare(*width);
        let next = if total == 0 {
            (i as u32 + 1) * u32::from(free) / count
        } else {
            used * u32::from(free) / total
        };
        *width = MIN_WIDTH + (next - edge) as u16;
        edge = next;
    }
}

pub(super) fn columns(width: f32, custom: Option<[u16; 7]>) -> Columns {
    let available = (width - 6. * GAP) as u16;
    let mut widths = custom.unwrap_or_else(|| {
        // Swing's preferred widths, with space reserved for the headings.
        let mut widths = COLUMNS.map(|(_, weight)| weight);
        let scale = f32::from(available) / f32::from(widths.iter().sum::<u16>());
        let mut remaining = available;
        for (w, minimum) in widths.iter_mut().zip([151, 72, 112, 76, 0, 103, 78]) {
            if minimum != 0 {
                *w = minimum.max((f32::from(*w) * scale) as u16);
                remaining = remaining.saturating_sub(*w);
            }
        }
        widths[4] = remaining.max(115);
        widths
    });
    fit(&mut widths, available);
    std::array::from_fn(|i| (COLUMNS[i].0, widths[i]))
}

pub(super) fn column_header(columns: Columns) -> View<'static> {
    let widths = columns.map(|(_, width)| width);
    let mut line = row![].height(26);
    for (i, (name, width)) in columns.into_iter().enumerate() {
        line = line.push(cell(name, width, 26));
        if i + 1 == widths.len() {
            break;
        }
        line = line.push(resize_handle(
            f32::from(width),
            false,
            false,
            move |value| {
                send(A::ColumnWidths(value.map(|value| {
                    let mut next = widths;
                    let total: u16 = widths[i..].iter().sum();
                    let reserve = MIN_WIDTH * (widths.len() - i - 1) as u16;
                    next[i] = (value.round() as u16).clamp(MIN_WIDTH, total - reserve);
                    let remaining = total - next[i];
                    fit(&mut next[i + 1..], remaining);
                    next
                })))
            },
        ));
    }
    paper(line, HEAD).width(Fill).into()
}

#[derive(Clone, Copy, PartialEq)]
enum Selection {
    Local(u64),
    Saved(Item),
}

#[derive(Default)]
pub(super) struct Table {
    offset: f32,
    height: f32,
    selected: Option<(Selection, usize)>,
}

impl Table {
    pub(super) fn scroll(&mut self, y: f32) {
        self.offset = y.max(0.);
    }

    pub(super) fn reveal(&mut self) {
        self.selected = None;
    }

    fn visible_selection(&self, height: f32) -> Option<(usize, f32)> {
        let (_, index) = self.selected?;
        let position = index as f32 * ROW - self.offset;
        (position >= 0. && position + ROW <= height).then_some((index, position))
    }

    pub(super) fn navigate(&mut self, index: usize) {
        match self.visible_selection(self.height) {
            // A page move keeps the cursor at the same height in the table.
            Some((old, position)) if old.abs_diff(index) > 1 => {
                self.offset = (index as f32 * ROW - position).max(0.);
            }
            None => self.offset = index as f32 * ROW,
            _ => {}
        }
        self.reveal();
    }

    fn sync(&mut self, selection: Selection, index: usize, count: usize, height: f32) -> Task<M> {
        let previous = self.selected.replace((selection, index));
        let mut y = self.offset;
        if let Some((old, row)) = previous
            && old == selection
            && row != index
        {
            // Preserve the row's screen position when earlier messages disappear.
            y += (index as f32 - row as f32) * ROW;
        }
        if previous.is_none_or(|(old, _)| old != selection) || self.height != height {
            let top = index as f32 * ROW;
            y = y.clamp(top + ROW - height, top);
        }
        self.height = height;
        y = y.clamp(0., (count as f32 * ROW - height).max(0.));
        if y == self.offset && previous.is_some() {
            return Task::none();
        }
        self.offset = y;
        operation::scroll_to(TABLE, operation::AbsoluteOffset { x: 0., y })
    }

    pub(super) fn visible(&self, count: usize, height: f32) -> Range<usize> {
        let y = self.offset.min((count as f32 * ROW - height).max(0.));
        let start = (y / ROW).floor() as usize;
        let end = ((y + height) / ROW).ceil() as usize;
        start..end.min(count)
    }

    pub(super) fn destination(&self, key: Named, index: usize, count: usize) -> Option<usize> {
        let last = count.checked_sub(1)?;
        let page = page_rows(self.height);
        match key {
            Named::ArrowUp => index.checked_sub(1),
            Named::ArrowDown => (index < last).then_some(index + 1),
            Named::PageUp => Some(index.saturating_sub(page)),
            Named::PageDown => Some((index + page).min(last)),
            Named::Home => Some(0),
            Named::End => Some(last),
            _ => None,
        }
    }

    pub(super) fn navigation(
        &self,
        count: usize,
        height: f32,
        navigate: impl Fn(usize) -> M,
    ) -> Option<View<'static>> {
        if count <= PAGE {
            return None;
        }
        let visible = self.visible(count, height);
        let page = page_rows(height);
        let anchor = self
            .visible_selection(height)
            .map(|(index, _)| index)
            .filter(|index| visible.contains(index))
            .unwrap_or(visible.start);
        let mut nav = row![label(format!(
            "{}–{} of {count}",
            visible.start + 1,
            visible.end
        ))]
        .height(26)
        .align_y(Center)
        .padding([0, 6])
        .spacing(12);
        if self.offset > 0. {
            nav = nav.push(link("Previous", navigate(anchor.saturating_sub(page))));
        }
        if self.offset + height < count as f32 * ROW {
            nav = nav.push(link("Next", navigate((anchor + page).min(count - 1))));
        }
        Some(nav.into())
    }
}

impl App {
    pub(in crate::traffic) fn sync_intercept_table(&mut self) -> Task<M> {
        let queue = &self.traffic.intercept;
        if !self.intercept_page() || !self.intercept_waiting() {
            self.traffic.intercept.table = Table::default();
            return Task::none();
        }
        let (key, index, count) = if let Some(item) = queue.live() {
            let index = queue.held.iter().position(|h| h.id == item.id).unwrap_or(0);
            (Selection::Local(item.id), index, queue.held.len())
        } else if let Some(item) = queue.pending.current() {
            (
                Selection::Saved(item),
                queue.pending.selected(),
                queue.pending.rows().len(),
            )
        } else {
            return Task::none();
        };
        let height = self.intercept_table_height(count);
        self.traffic.intercept.table.sync(key, index, count, height)
    }
}

pub(super) fn rows<'a>(
    visible: Range<usize>,
    count: usize,
    height: f32,
    build: impl Fn(usize) -> View<'a>,
) -> View<'a> {
    let window = visible.start.saturating_sub(BUFFER)..(visible.end + BUFFER).min(count);
    let mut list = Column::new().width(Fill);
    if window.start > 0 {
        list = list.push(space().height(window.start as f32 * ROW));
    }
    let tail = count - window.end;
    list = list.extend(window.map(build));
    if tail > 0 {
        list = list.push(space().height(tail as f32 * ROW));
    }
    scrollable(list)
        .id(TABLE)
        .height(height)
        .on_scroll(|v| send(A::Scroll(v.absolute_offset().y)))
        .into()
}
