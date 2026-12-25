use crate::{Message as M, View, widgets::*};
use iced::{
    Center, Color, Event, Fill, Font, Length, Point, Rectangle, Renderer, Size, Task, Theme,
    advanced::{
        Clipboard, Layout, Shell, Widget, layout, mouse, renderer,
        text::{self as adv_text, Paragraph},
        widget::{Operation, Tree, operate, operation::Outcome, tree},
    },
    alignment,
    keyboard::{self, Key, key::Named},
    widget::{column, *},
    window,
};
use kibo::{
    comparer::{
        Item,
        diff::{self, Block, Kind, Mode},
    },
    core::bytes,
};
use std::{fmt::Write as _, ops::Range};

// Exact diff palette from ui.Theme (light and dark).
const MODIFIED: Color = Color::from_rgb8(0xC7, 0xDC, 0xF5);
const DELETED: Color = Color::from_rgb8(0xF7, 0xC9, 0xC9);
const ADDED: Color = Color::from_rgb8(0xCB, 0xE8, 0xCB);
const MODIFIED_DARK: Color = Color::from_rgb8(0x2B, 0x45, 0x66);
const DELETED_DARK: Color = Color::from_rgb8(0x6B, 0x2B, 0x2B);
const ADDED_DARK: Color = Color::from_rgb8(0x2B, 0x5B, 0x2B);

// Exact hex palette from ui.Theme (light and dark).
const HEX_OFFSET_LIGHT: Color = Color::from_rgb8(0x88, 0x88, 0x88);
const HEX_OFFSET_DARK: Color = Color::from_rgb8(0xA0, 0xA0, 0xA0);
const HEX_ASCII_LIGHT: Color = Color::from_rgb8(0x33, 0x55, 0x88);
const HEX_ASCII_DARK: Color = Color::from_rgb8(0xBB, 0xCD, 0xFF);

const ROW: f32 = 18.;
const FONT_SIZE: f32 = 13.;
const PAGE: usize = 200;
const HEX_WIDTH: usize = 16;
const TEXT_WIDTH: usize = 66;
const HEX_HEADER: &str = "          00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  ASCII";

pub(crate) fn diff_color(kind: Kind, dark: bool) -> Option<Color> {
    match (kind, dark) {
        (Kind::Same, _) => None,
        (Kind::Modified, false) => Some(MODIFIED),
        (Kind::Modified, true) => Some(MODIFIED_DARK),
        (Kind::Deleted, false) => Some(DELETED),
        (Kind::Deleted, true) => Some(DELETED_DARK),
        (Kind::Added, false) => Some(ADDED),
        (Kind::Added, true) => Some(ADDED_DARK),
    }
}

fn hex_offset_color(dark: bool) -> Color {
    if dark {
        HEX_OFFSET_DARK
    } else {
        HEX_OFFSET_LIGHT
    }
}

fn hex_ascii_color(dark: bool) -> Color {
    if dark {
        HEX_ASCII_DARK
    } else {
        HEX_ASCII_LIGHT
    }
}

fn format_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn visible_text_char(b: u8) -> char {
    match b {
        b'\n' => '↵',
        b'\r' => '␍',
        b'\t' => '→',
        0..=31 | 127..=159 => '·',
        _ => char::from(b),
    }
}

fn ascii_char(b: u8) -> char {
    if (32..=126).contains(&b) {
        char::from(b)
    } else {
        '.'
    }
}

fn format_hex_bytes(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(3));
    for (i, &b) in data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_hex_row(offset: usize, chunk: &[u8]) -> String {
    let mut out = String::with_capacity(78);
    let _ = write!(out, "{offset:08x}  ");
    for j in 0..HEX_WIDTH {
        if let Some(&b) = chunk.get(j) {
            let _ = write!(out, "{b:02x} ");
        } else {
            out.push_str("   ");
        }
        if j == 7 {
            out.push(' ');
        }
    }
    out.push(' ');
    for &b in chunk {
        out.push(ascii_char(b));
    }
    out
}

fn format_hex_dump(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(5));
    for (i, chunk) in data.chunks(HEX_WIDTH).enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&format_hex_row(i * HEX_WIDTH, chunk));
    }
    out
}

#[derive(Debug, Clone)]
pub enum WindowEvent {
    Hex(usize, bool),
    Scroll(usize, f32),
    ViewportStep(window::Id, usize, bool),
    Sync(bool),
    Jump(usize, bool),
    Page(usize, usize),
    Select(usize, Option<Range<usize>>),
    SelectAll(usize),
    Copy(usize),
}

struct StepViewport {
    id: iced::widget::Id,
    forward: bool,
    y: Option<f32>,
}

impl Operation<f32> for StepViewport {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation<f32>)) {
        visit(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&iced::widget::Id>,
        bounds: Rectangle,
        content: Rectangle,
        translation: iced::Vector,
        state: &mut dyn iced::advanced::widget::operation::Scrollable,
    ) {
        if id != Some(&self.id) {
            return;
        }
        let step = if self.forward {
            bounds.height
        } else {
            -bounds.height
        };
        let y = (translation.y + step).clamp(0., (content.height - bounds.height).max(0.));
        state.scroll_to(operation::AbsoluteOffset {
            x: None,
            y: Some(y),
        });
        self.y = Some(y);
    }

    fn finish(&self) -> Outcome<f32> {
        self.y.map_or(Outcome::None, Outcome::Some)
    }
}

struct Pane {
    item: Item,
    scroll: iced::widget::Id,
    starts: Vec<usize>,
    page: usize,
    hex: bool,
    current: Option<usize>,
    selection: Option<Range<usize>>,
    y: f32,
}

fn rows(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split_inclusive(|&b| b == b'\n')
        .flat_map(|line| line.chunks(TEXT_WIDTH))
}

impl Pane {
    fn new(item: Item) -> Self {
        let mut starts = vec![0];
        let mut pos = 0;
        for (i, line) in rows(&item.data).enumerate() {
            if i > 0 && i % PAGE == 0 {
                starts.push(pos);
            }
            pos += line.len();
        }
        Self {
            item,
            starts,
            scroll: iced::widget::Id::unique(),
            page: 0,
            hex: false,
            current: None,
            selection: None,
            y: 0.,
        }
    }

    fn pages(&self) -> usize {
        if self.hex {
            self.item.data.len().div_ceil(PAGE * HEX_WIDTH).max(1)
        } else {
            self.starts.len().max(1)
        }
    }

    fn start(&self) -> usize {
        if self.hex {
            self.page * PAGE * HEX_WIDTH
        } else {
            self.starts[self.page.min(self.starts.len().saturating_sub(1))]
        }
    }

    fn page_rows(&self) -> Vec<Range<usize>> {
        let mut offset = self.start();
        let data = self.item.data.get(offset..).unwrap_or_default();
        let lengths: Vec<usize> = if self.hex {
            data.chunks(HEX_WIDTH).take(PAGE).map(<[u8]>::len).collect()
        } else {
            rows(data).take(PAGE).map(<[u8]>::len).collect()
        };
        lengths
            .into_iter()
            .map(|n| {
                let r = offset..offset + n;
                offset += n;
                r
            })
            .collect()
    }

    fn go(&mut self, byte: usize) -> Task<M> {
        let byte = byte.min(self.item.data.len().saturating_sub(1));
        let row = if self.hex {
            self.page = byte / (PAGE * HEX_WIDTH);
            byte / HEX_WIDTH % PAGE
        } else {
            self.page = self
                .starts
                .partition_point(|&p| p <= byte)
                .saturating_sub(1);
            let mut pos = self.start();
            rows(&self.item.data[pos..])
                .take_while(|line| {
                    pos += line.len();
                    pos <= byte
                })
                .count()
        };
        self.y = row.saturating_sub(2) as f32 * ROW;
        operation::scroll_to(
            self.scroll.clone(),
            operation::AbsoluteOffset { x: 0., y: self.y },
        )
    }

    fn byte_at(&self, point: Point, page_rows: &[Range<usize>]) -> usize {
        let Some(row) = row_at(page_rows, point.y) else {
            return 0;
        };
        let slice = &self.item.data[row.clone()];
        if point.x <= 0. || slice.is_empty() {
            return row.start;
        }
        let display = if self.hex {
            format_hex_row(row.start, slice)
        } else {
            slice.iter().map(|&b| visible_text_char(b)).collect()
        };
        let paragraph = <Renderer as adv_text::Renderer>::Paragraph::with_text(adv_text::Text {
            content: &display,
            bounds: Size::new(f32::INFINITY, ROW),
            size: FONT_SIZE.into(),
            line_height: adv_text::LineHeight::Absolute(ROW.into()),
            font: Font::MONOSPACE,
            align_x: adv_text::Alignment::Left,
            align_y: alignment::Vertical::Top,
            shaping: adv_text::Shaping::Advanced,
            wrapping: adv_text::Wrapping::None,
        });
        let cursor = paragraph
            .hit_test(Point::new(point.x, ROW / 2.))
            .map_or(display.len(), |hit| hit.cursor());
        let char_col = display[..display.floor_char_boundary(cursor)]
            .chars()
            .count();
        if self.hex {
            row.start + hex_col_to_byte(char_col, slice.len())
        } else {
            row.start + char_col.min(slice.len())
        }
    }
}

/// Map a character column inside `format_hex_row` to a byte offset within the row (`0..=row_len`).
fn hex_col_to_byte(char_col: usize, row_len: usize) -> usize {
    if char_col < 10 {
        return 0;
    }
    // 10..34: bytes 0..8 (3 chars each)
    if char_col < 34 {
        return ((char_col - 10) / 3).min(row_len);
    }
    // 34: midpoint spacer between byte 7 and byte 8
    if char_col == 34 {
        return 8.min(row_len);
    }
    // 35..59: bytes 8..16 (3 chars each)
    if char_col < 59 {
        return (8 + (char_col - 35) / 3).min(row_len);
    }
    // 59: spacer before ASCII column
    if char_col == 59 {
        return row_len;
    }
    // 60..: ASCII column (1 char per byte)
    (char_col - 60).min(row_len)
}

pub(crate) struct Comparison {
    pub title: String,
    panes: [Pane; 2],
    blocks: Vec<Block>,
    changes: Vec<usize>,
    sync: bool,
    active_side: usize,
}

fn range(block: &Block, side: usize) -> Range<usize> {
    if side == 0 {
        block.left.clone()
    } else {
        block.right.clone()
    }
}

impl Comparison {
    pub fn new(items: [Item; 2], mode: Mode, sync: bool) -> Self {
        let blocks = diff::compare(&items[0].data, &items[1].data, mode);
        let changes: Vec<_> = blocks
            .iter()
            .enumerate()
            .filter_map(|(i, b)| (b.kind != Kind::Same).then_some(i))
            .collect();
        let n = changes.len();
        let title = format!(
            "{} compare of #{} and #{}  ({n} difference{})",
            if mode == Mode::Words { "Word" } else { "Byte" },
            items[0].id,
            items[1].id,
            if n == 1 { "" } else { "s" }
        );
        Self {
            panes: items.map(Pane::new),
            title,
            blocks,
            changes,
            sync,
            active_side: 0,
        }
    }

    pub fn selected_text(&self, side: usize) -> Option<String> {
        let pane = self.panes.get(side)?;
        let sel = pane.selection.as_ref()?;
        let slice = pane.item.data.get(sel.clone())?;
        if slice.is_empty() {
            return None;
        }
        Some(if pane.hex {
            format_hex_bytes(slice)
        } else {
            bytes::latin1(slice)
        })
    }

    pub fn copy_text(&self, side: usize) -> String {
        if let Some(selected) = self.selected_text(side) {
            return selected;
        }
        let Some(pane) = self.panes.get(side) else {
            return String::new();
        };
        if pane.item.data.is_empty() {
            return String::new();
        }
        if pane.hex {
            format_hex_dump(&pane.item.data)
        } else {
            bytes::latin1(&pane.item.data)
        }
    }

    fn kind_at(&self, side: usize, byte: usize) -> Kind {
        let idx = self.blocks.partition_point(|b| range(b, side).end <= byte);
        for block in &self.blocks[idx..] {
            let part = range(block, side);
            if part.start > byte {
                break;
            }
            if part.contains(&byte) {
                return block.kind;
            }
        }
        Kind::Same
    }

    fn follow(&mut self, side: usize) -> Task<M> {
        let page = self.panes[side].page;
        let y = self.panes[side].y;
        let other = &mut self.panes[1 - side];
        other.page = page.min(other.pages().saturating_sub(1));
        other.y = y;
        operation::scroll_to(
            other.scroll.clone(),
            operation::AbsoluteOffset {
                x: None,
                y: Some(y),
            },
        )
    }

    pub fn update(&mut self, event: WindowEvent) -> Task<M> {
        use WindowEvent::*;
        match event {
            Sync(value) => {
                self.sync = value;
                if value {
                    return self.follow(0);
                }
            }
            Scroll(side, raw_y) if side < 2 => {
                let y = if raw_y.is_finite() { raw_y.max(0.) } else { 0. };
                self.panes[side].y = y;
                if self.sync && (self.panes[1 - side].y - y).abs() > 0.5 {
                    return self.follow(side);
                }
            }
            Scroll(_, _) => {}
            ViewportStep(id, side, forward) => {
                let Some(pane) = self.panes.get(side) else {
                    return Task::none();
                };
                self.active_side = side;
                return operate(StepViewport {
                    id: pane.scroll.clone(),
                    forward,
                    y: None,
                })
                .map(move |y| M::Comparison(id, Scroll(side, y)));
            }
            Hex(side, value) if side < 2 => {
                self.active_side = side;
                let pane = &mut self.panes[side];
                let pos = pane
                    .current
                    .and_then(|i| self.changes.get(i))
                    .and_then(|&idx| self.blocks.get(idx))
                    .map_or_else(|| pane.start(), |block| range(block, side).start);
                pane.hex = value;
                return pane.go(pos);
            }
            Hex(_, _) => {}
            Page(side, page) if side < 2 => {
                self.active_side = side;
                let pane = &mut self.panes[side];
                pane.page = page.min(pane.pages().saturating_sub(1));
                pane.current = None;
                let task = pane.go(pane.start());
                return if self.sync {
                    self.panes[1 - side].current = None;
                    Task::batch([task, self.follow(side)])
                } else {
                    task
                };
            }
            Page(_, _) => {}
            Jump(side, forward) if side < 2 => {
                self.active_side = side;
                let n = self.changes.len();
                if n == 0 {
                    return Task::none();
                }
                let target = match (self.panes[side].current, forward) {
                    (None, true) => 0,
                    (None, false) => n - 1,
                    (Some(i), true) => (i + 1) % n,
                    (Some(i), false) => (i + n - 1) % n,
                };
                let Some(block) = self.changes.get(target).and_then(|&idx| self.blocks.get(idx)) else {
                    return Task::none();
                };
                let mut tasks = Vec::new();
                for (i, pane) in self.panes.iter_mut().enumerate() {
                    if self.sync || i == side {
                        pane.current = Some(target);
                        tasks.push(pane.go(range(block, i).start));
                    }
                }
                return Task::batch(tasks);
            }
            Jump(_, _) => {}
            Select(side, selected) => {
                if side < 2 {
                    self.active_side = side;
                    let len = self.panes[side].item.data.len();
                    self.panes[side].selection = selected.and_then(|r| {
                        let start = r.start.min(len);
                        let end = r.end.min(len);
                        (start < end).then_some(start..end)
                    });
                }
            }
            SelectAll(side) => {
                if side < 2 {
                    self.active_side = side;
                    let len = self.panes[side].item.data.len();
                    self.panes[side].selection = (len > 0).then_some(0..len);
                }
            }
            Copy(side) => {
                if side < 2 {
                    self.active_side = side;
                    let text = self.copy_text(side);
                    if !text.is_empty() {
                        return iced::clipboard::write(text);
                    }
                }
            }
        }
        Task::none()
    }

    fn text_spans(
        &self,
        side: usize,
        bytes_range: Range<usize>,
        dark: bool,
    ) -> Vec<text::Span<'static, ()>> {
        let pane = &self.panes[side];
        let selection = pane.selection.as_ref();
        let mut spans = Vec::<text::Span<'static, ()>>::new();
        let first = self
            .blocks
            .partition_point(|b| range(b, side).end <= bytes_range.start);
        for b in &self.blocks[first..] {
            let part = range(b, side);
            if part.start >= bytes_range.end {
                break;
            }
            if part.is_empty() {
                continue;
            }
            let seg_start = part.start.max(bytes_range.start);
            let seg_end = part.end.min(bytes_range.end);
            let diff_bg = diff_color(b.kind, dark);
            let mut at = seg_start;
            while at < seg_end {
                let (end, selected) = if let Some(sel) = selection {
                    if sel.contains(&at) {
                        (seg_end.min(sel.end), true)
                    } else if at < sel.start {
                        (seg_end.min(sel.start), false)
                    } else {
                        (seg_end, false)
                    }
                } else {
                    (seg_end, false)
                };
                let value: String = pane.item.data[at..end]
                    .iter()
                    .map(|&byte| visible_text_char(byte))
                    .collect();
                let mut sp = span(value);
                if selected {
                    let sel_bg = if dark { ACCENT } else { ACCENT_LIGHT };
                    sp = sp.color(on_accent(sel_bg)).background(sel_bg);
                } else {
                    sp = sp.background_maybe(diff_bg);
                }
                spans.push(sp);
                at = end;
            }
        }
        spans
    }

    fn hex_spans(
        &self,
        side: usize,
        bytes_range: Range<usize>,
        dark: bool,
    ) -> Vec<text::Span<'static, ()>> {
        let pane = &self.panes[side];
        let selection = pane.selection.as_ref();
        let slice = &pane.item.data[bytes_range.clone()];
        let mut spans = Vec::<text::Span<'static, ()>>::with_capacity(HEX_WIDTH * 2 + 4);
        spans.push(span(format!("{:08x}  ", bytes_range.start)).color(hex_offset_color(dark)));

        // Precompute (selected, diff_kind) for every byte in this 16-byte row.
        let mut styles = [(false, Kind::Same); HEX_WIDTH];
        for (j, slot) in styles.iter_mut().take(slice.len()).enumerate() {
            let abs = bytes_range.start + j;
            let sel = selection.is_some_and(|r| r.contains(&abs));
            let kind = self.kind_at(side, abs);
            *slot = (sel, kind);
        }

        // Hex byte columns (0..16) with midpoint gap after byte 7 and padding on short last row.
        for j in 0..HEX_WIDTH {
            if let Some(&byte) = slice.get(j) {
                let (sel, kind) = styles[j];
                let sel_bg = if dark { ACCENT } else { ACCENT_LIGHT };
                let mut hex_span = span(format!("{byte:02x}"));
                if sel {
                    hex_span = hex_span.color(on_accent(sel_bg)).background(sel_bg);
                } else {
                    hex_span = hex_span.background_maybe(diff_color(kind, dark));
                }
                spans.push(hex_span);

                let bridge = j + 1 < slice.len() && j != 7 && styles[j + 1] == (sel, kind);
                let mut sep = span(" ");
                if bridge {
                    if sel {
                        sep = sep.background(sel_bg);
                    } else {
                        sep = sep.background_maybe(diff_color(kind, dark));
                    }
                }
                spans.push(sep);
            } else {
                spans.push(span("   "));
            }
            if j == 7 {
                spans.push(span(" "));
            }
        }

        // Gap before ASCII column.
        spans.push(span(" "));

        // ASCII column, grouping consecutive bytes with matching (selected, diff_kind).
        let ascii_fg = hex_ascii_color(dark);
        let mut j = 0;
        while j < slice.len() {
            let style = styles[j];
            let start = j;
            while j < slice.len() && styles[j] == style {
                j += 1;
            }
            let text: String = slice[start..j].iter().map(|&b| ascii_char(b)).collect();
            let (sel, kind) = style;
            let mut sp = span(text);
            if sel {
                let sel_bg = if dark { ACCENT } else { ACCENT_LIGHT };
                sp = sp.color(on_accent(sel_bg)).background(sel_bg);
            } else {
                sp = sp.color(ascii_fg).background_maybe(diff_color(kind, dark));
            }
            spans.push(sp);
        }

        spans
    }

    fn line(&self, side: usize, bytes_range: Range<usize>, dark: bool) -> View<'static> {
        let spans = if self.panes[side].hex {
            self.hex_spans(side, bytes_range, dark)
        } else {
            self.text_spans(side, bytes_range, dark)
        };
        container(
            rich_text(spans)
                .font(Font::MONOSPACE)
                .size(FONT_SIZE)
                .line_height(adv_text::LineHeight::Absolute(ROW.into()))
                .wrapping(text::Wrapping::None),
        )
        .height(ROW)
        .into()
    }

    fn side(&self, id: window::Id, i: usize, dark: bool) -> View<'_> {
        use WindowEvent::*;
        let send = move |event| M::Comparison(id, event);
        let pane = &self.panes[i];
        let has_data = !pane.item.data.is_empty();
        let has_selection = pane.selection.is_some();
        let copy_help = if has_selection {
            "Copy selection (Ctrl+C)"
        } else {
            "Copy pane (Ctrl+C)"
        };
        let copy_btn = tooltip(
            control(
                label("Copy").tone(if has_data {
                    INK
                } else {
                    Color::from_rgb8(150, 150, 150)
                }),
                M::Ignore,
                HEAD,
            )
            .on_press_maybe(has_data.then_some(send(Copy(i))))
            .padding([3, 8]),
            paper(label(crate::platform::shortcut(copy_help)), HEAD).padding(5),
            tooltip::Position::Bottom,
        );
        let mut head = row![
            tab("Text", send(Hex(i, false)), !pane.hex),
            tab("Hex", send(Hex(i, true)), pane.hex),
            space().width(Fill),
            copy_btn
        ]
        .spacing(6)
        .align_y(Center);
        if pane.pages() > 1 {
            head = head
                .push(link("‹", send(Page(i, pane.page.saturating_sub(1)))))
                .push(label(format!(" {} / {} ", pane.page + 1, pane.pages())))
                .push(link("›", send(Page(i, pane.page + 1))));
        }

        let page_rows = pane.page_rows();
        let mut lines = column![].width(Length::Shrink);
        for row_range in &page_rows {
            lines = lines.push(self.line(i, row_range.clone(), dark));
        }
        let overlay: View = iced::Element::new(SelectionOverlay {
            pane,
            page_rows,
            id,
            side: i,
            active: self.active_side == i,
        });
        let content = scrollable(stack![lines, overlay])
            .width(Fill)
            .height(Fill)
            .direction(scrollable::Direction::Both {
                horizontal: Default::default(),
                vertical: Default::default(),
            })
            .id(pane.scroll.clone())
            .on_scroll(move |vp| send(Scroll(i, vp.absolute_offset().y)));

        let body: View = if pane.hex {
            let hex_header = container(
                text(HEX_HEADER)
                    .font(Font::MONOSPACE)
                    .size(FONT_SIZE)
                    .color(hex_offset_color(dark))
                    .wrapping(text::Wrapping::None),
            )
            .padding(iced::padding::bottom(2));
            column![hex_header, hline(), content]
                .spacing(2)
                .height(Fill)
                .into()
        } else {
            content.into()
        };

        let has_changes = !self.changes.is_empty();
        let mut bottom = row![
            label(format!("Length: {}", format_count(pane.item.data.len()))),
            space().width(Fill)
        ]
        .align_y(Center)
        .spacing(5);
        if let Some(index) = pane.current {
            bottom = bottom.push(label(format!("{} / {}", index + 1, self.changes.len())));
        }
        for (name, help, forward) in [
            ("‹ Δ", "Previous difference", false),
            ("Δ ›", "Next difference", true),
        ] {
            let jump_btn = control(
                label(name).tone(if has_changes {
                    INK
                } else {
                    Color::from_rgb8(150, 150, 150)
                }),
                M::Ignore,
                HEAD,
            )
            .on_press_maybe(has_changes.then_some(send(Jump(i, forward))))
            .padding([3, 8]);
            bottom = bottom.push(tooltip(
                jump_btn,
                paper(label(help), HEAD).padding(5),
                tooltip::Position::Top,
            ));
        }
        for (name, help, forward) in [
            ("↑", "Scroll up one viewport", false),
            ("↓", "Scroll down one viewport", true),
        ] {
            let step = control(label(name), M::Ignore, HEAD)
                .on_press_maybe(has_data.then_some(send(ViewportStep(id, i, forward))))
                .padding([3, 8]);
            bottom = bottom.push(tooltip(
                step,
                paper(label(help), HEAD).padding(5),
                tooltip::Position::Top,
            ));
        }
        column![
            head,
            hline(),
            paper(body, WHITE).padding(5).height(Fill),
            hline(),
            bottom
        ]
        .spacing(2)
        .width(Fill)
        .height(Fill)
        .into()
    }

    pub fn view(&self, id: window::Id, dark: bool) -> View<'_> {
        let key = |name: &'static str, kind: Kind| {
            let color = diff_color(kind, dark).unwrap_or(HEAD);
            container(bold(name))
                .padding([2, 6])
                .style(move |_| container::background(color))
        };
        let footer = row![
            bold("Key:"),
            key("Modified", Kind::Modified),
            key("Deleted", Kind::Deleted),
            key("Added", Kind::Added),
            space().width(Fill),
            checkbox(self.sync)
                .label("Sync views")
                .text_size(13)
                .on_toggle(move |b| M::Comparison(id, WindowEvent::Sync(b)))
        ]
        .align_y(Center)
        .spacing(7);
        paper(
            column![
                row![self.side(id, 0, dark), self.side(id, 1, dark)]
                    .spacing(25)
                    .height(Fill),
                footer
            ]
            .spacing(8),
            BG,
        )
        .padding(10)
        .height(Fill)
        .width(Fill)
        .into()
    }
}

struct SelectionOverlay<'a> {
    pane: &'a Pane,
    page_rows: Vec<Range<usize>>,
    id: window::Id,
    side: usize,
    active: bool,
}

#[derive(Default)]
struct DragState {
    anchor: Option<usize>,
    click: Option<mouse::Click>,
}

fn word_range(data: &[u8], at: usize) -> Range<usize> {
    if data.is_empty() {
        return 0..0;
    }
    let idx = at.min(data.len().saturating_sub(1));
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_word(data[idx]) {
        return idx..idx + 1;
    }
    let mut start = idx;
    while start > 0 && is_word(data[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < data.len() && is_word(data[end]) {
        end += 1;
    }
    start..end
}

fn row_at(page_rows: &[Range<usize>], y: f32) -> Option<&Range<usize>> {
    page_rows.get(((y / ROW) as usize).min(page_rows.len().saturating_sub(1)))
}

impl Widget<M, Theme, Renderer> for SelectionOverlay<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Fill, Fill)
    }

    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<DragState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(DragState::default())
    }

    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn draw(
        &self,
        _: &Tree,
        _: &mut Renderer,
        _: &Theme,
        _: &renderer::Style,
        _: Layout<'_>,
        _: mouse::Cursor,
        _: &Rectangle,
    ) {
    }

    fn mouse_interaction(
        &self,
        _: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) {
            mouse::Interaction::Text
        } else {
            mouse::Interaction::None
        }
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        use mouse::{Button::Left, Event::*};
        let drag = tree.state.downcast_mut::<DragState>();
        let bounds = layout.bounds();
        match event {
            Event::Mouse(ButtonPressed(Left)) if cursor.is_over(*viewport) => {
                let Some(point) = cursor.position_in(bounds) else {
                    return;
                };
                let click = mouse::Click::new(point, Left, drag.click);
                drag.click = Some(click);
                let at = self.pane.byte_at(point, &self.page_rows);
                let range = match click.kind() {
                    mouse::click::Kind::Single => at..at,
                    mouse::click::Kind::Double => {
                        if self.pane.hex {
                            let end = (at + 1).min(self.pane.item.data.len());
                            let start = end.saturating_sub(1);
                            start..end
                        } else {
                            word_range(&self.pane.item.data, at)
                        }
                    }
                    mouse::click::Kind::Triple => {
                        row_at(&self.page_rows, point.y).cloned().unwrap_or(at..at)
                    }
                };
                drag.anchor = Some(range.start);
                shell.publish(M::Comparison(
                    self.id,
                    WindowEvent::Select(self.side, (!range.is_empty()).then_some(range)),
                ));
                shell.capture_event();
            }
            Event::Mouse(CursorMoved { .. }) => {
                if let Some(anchor) = drag.anchor
                    && let Some(point) = cursor.position_from(bounds.position())
                {
                    let at = self.pane.byte_at(point, &self.page_rows);
                    let range = anchor.min(at)..anchor.max(at);
                    shell.publish(M::Comparison(
                        self.id,
                        WindowEvent::Select(self.side, (!range.is_empty()).then_some(range)),
                    ));
                    shell.capture_event();
                }
            }
            Event::Mouse(ButtonReleased(Left)) | Event::Window(iced::window::Event::Unfocused) => {
                drag.anchor = None;
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat: false,
                ..
            }) if self.active => {
                if modifiers.command() && !modifiers.alt() {
                    if let Key::Character(c) = key.as_ref() {
                        if c.eq_ignore_ascii_case("c") {
                            shell.publish(M::Comparison(self.id, WindowEvent::Copy(self.side)));
                            shell.capture_event();
                        } else if c.eq_ignore_ascii_case("a") {
                            shell
                                .publish(M::Comparison(self.id, WindowEvent::SelectAll(self.side)));
                            shell.capture_event();
                        }
                    }
                } else if matches!(key, Key::Named(Named::Escape)) && self.pane.selection.is_some()
                {
                    shell.publish(M::Comparison(self.id, WindowEvent::Select(self.side, None)));
                    shell.capture_event();
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn viewport_arrows_move_one_visible_height_and_follow_the_sync_flag() {
        use iced::advanced::widget::operation::{Scrollable, scrollable::RelativeOffset};
        use iced::futures::StreamExt;
        use iced_runtime::Action;

        #[derive(Default)]
        struct ScrollState(Option<f32>);
        impl Scrollable for ScrollState {
            fn snap_to(&mut self, _: RelativeOffset<Option<f32>>) {
                unreachable!()
            }
            fn scroll_to(&mut self, offset: operation::AbsoluteOffset<Option<f32>>) {
                assert_eq!(offset.x, None);
                self.0 = offset.y;
            }
            fn scroll_by(&mut self, _: operation::AbsoluteOffset, _: Rectangle, _: Rectangle) {
                unreachable!()
            }
        }

        let text = b"row\n".repeat(50);
        let mut cmp = Comparison::new(pair(&text, &text), Mode::Bytes, false);
        let window = window::Id::unique();
        let id = cmp.panes[0].scroll.clone();
        let bounds = Rectangle {
            width: 350.,
            height: 100.,
            ..Rectangle::default()
        };
        let content = Rectangle {
            height: 300.,
            ..bounds
        };
        for (sync, forward, current, expected, other) in [
            (false, true, 30., 130., 0.),
            (true, true, 130., 200., 200.),
            (true, false, 200., 100., 100.),
        ] {
            cmp.sync = sync;
            let task = cmp.update(WindowEvent::ViewportStep(window, 0, forward));
            let mut stream = iced_runtime::task::into_stream(task).unwrap();
            let Some(Action::Widget(mut op)) = stream.next().await else {
                panic!("expected viewport widget operation");
            };
            let mut state = ScrollState::default();
            op.scrollable(
                Some(&id),
                bounds,
                content,
                iced::Vector::new(0., current),
                &mut state,
            );
            let _ = op.finish();
            assert_eq!(state.0, Some(expected));
            let Some(Action::Output(M::Comparison(id, event))) = stream.next().await else {
                panic!("expected viewport scroll completion");
            };
            assert_eq!(id, window);
            let _ = cmp.update(event);
            assert_eq!((cmp.panes[0].y, cmp.panes[1].y), (expected, other));
            assert_eq!(cmp.panes[0].page, 0);
        }
    }

    #[test]
    fn triple_click_at_a_new_row_start_selects_that_row() {
        let comparison = Comparison::new(pair(b"first\nsecond\n", b""), Mode::Bytes, false);
        let pane = &comparison.panes[0];
        let rows = pane.page_rows();
        // Both clicks map to the same byte boundary, but to different visible rows.
        assert_eq!(pane.byte_at(Point::new(10_000., 1.), &rows), 6);
        assert_eq!(pane.byte_at(Point::new(0., ROW + 1.), &rows), 6);
        assert_eq!(row_at(&rows, 1.), Some(&(0..6)));
        assert_eq!(row_at(&rows, ROW + 1.), Some(&(6..13)));
    }

    #[tokio::test]
    async fn visual_diff_colors_modified_bytes_in_text_and_hex_and_copies_selection() {
        use iced::futures::StreamExt;
        use iced_runtime::{Action, clipboard};

        let mut comparison = Comparison::new(pair(b"cat", b"cut"), Mode::Bytes, false);
        let text = comparison.text_spans(1, 0..3, false);
        let modified = Some(iced::Background::Color(Color::from_rgb8(0xC7, 0xDC, 0xF5)));
        let background = |span: &text::Span<'_, ()>| span.highlight.map(|h| h.background);
        assert_eq!(text.len(), 3);
        assert_eq!(text[1].text.as_ref(), "u");
        assert_eq!(background(&text[0]), None);
        assert_eq!(background(&text[1]), modified);
        assert_eq!(background(&text[2]), None);

        let hex = comparison.hex_spans(1, 0..3, false);
        for fragment in ["75", "u"] {
            let span = hex
                .iter()
                .find(|span| span.text.as_ref() == fragment)
                .unwrap();
            assert_eq!(background(span), modified);
        }
        let _ = comparison.update(WindowEvent::Hex(1, true));
        let _ = comparison.update(WindowEvent::Select(1, Some(1..2)));
        let mut stream =
            iced_runtime::task::into_stream(comparison.update(WindowEvent::Copy(1))).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Write { contents, .. })) =
            stream.next().await
        else {
            panic!("expected clipboard write");
        };
        assert_eq!(contents, "75");
    }

    fn pair(left: &[u8], right: &[u8]) -> [Item; 2] {
        [
            Item {
                id: 1,
                data: left.to_vec().into(),
            },
            Item {
                id: 2,
                data: right.to_vec().into(),
            },
        ]
    }

    #[test]
    fn jumps_cross_pages_and_sync_preserves_the_other_view_mode() {
        let data = b"row\n".repeat(450);
        let mut changed = data.clone();
        changed[1600] = b'R';
        let mut result = Comparison::new(pair(&data, &changed), Mode::Words, true);
        assert_eq!(result.changes.len(), 1);
        let _ = result.update(WindowEvent::Jump(0, true));
        assert_eq!(result.panes[0].page, 2);
        assert_eq!(result.panes[1].page, 2);
        let _ = result.update(WindowEvent::Hex(1, true));
        assert!(result.panes[1].hex);
        assert_eq!(result.panes[1].page, 0);
        assert!(!result.panes[0].hex);
        let _ = result.update(WindowEvent::Sync(false));
        let _ = result.update(WindowEvent::Page(0, 1));
        assert_eq!(result.panes[1].page, 0);
        drop(result.view(window::Id::unique(), false));
    }

    #[test]
    fn diff_colors_match_rust_theme_in_light_and_dark_modes() {
        assert_eq!(diff_color(Kind::Same, false), None);
        assert_eq!(diff_color(Kind::Same, true), None);
        assert_eq!(
            diff_color(Kind::Modified, false),
            Some(Color::from_rgb8(0xC7, 0xDC, 0xF5))
        );
        assert_eq!(
            diff_color(Kind::Deleted, false),
            Some(Color::from_rgb8(0xF7, 0xC9, 0xC9))
        );
        assert_eq!(
            diff_color(Kind::Added, false),
            Some(Color::from_rgb8(0xCB, 0xE8, 0xCB))
        );
        assert_eq!(
            diff_color(Kind::Modified, true),
            Some(Color::from_rgb8(0x2B, 0x45, 0x66))
        );
        assert_eq!(
            diff_color(Kind::Deleted, true),
            Some(Color::from_rgb8(0x6B, 0x2B, 0x2B))
        );
        assert_eq!(
            diff_color(Kind::Added, true),
            Some(Color::from_rgb8(0x2B, 0x5B, 0x2B))
        );
    }

    #[test]
    fn text_and_hex_selection_and_copy_preserve_exact_bytes() {
        let mut result = Comparison::new(
            pair(b"GET /a\r\nHost: one", b"POST /b\r\nHost: two"),
            Mode::Words,
            false,
        );
        assert_eq!(result.selected_text(0), None);
        assert_eq!(result.copy_text(0), "GET /a\r\nHost: one");

        let _ = result.update(WindowEvent::Select(0, Some(0..8)));
        assert_eq!(result.selected_text(0).as_deref(), Some("GET /a\r\n"));
        assert_eq!(result.copy_text(0), "GET /a\r\n");

        // Switching to Hex keeps the byte selection and formats copy output as hex bytes.
        let _ = result.update(WindowEvent::Hex(0, true));
        assert_eq!(
            result.selected_text(0).as_deref(),
            Some("47 45 54 20 2f 61 0d 0a")
        );
        assert_eq!(result.copy_text(0), "47 45 54 20 2f 61 0d 0a");

        // Clearing selection in Hex mode copies the full formatted hex dump including ASCII.
        let _ = result.update(WindowEvent::Select(0, None));
        let dump = result.copy_text(0);
        assert!(dump.starts_with(
            "00000000  47 45 54 20 2f 61 0d 0a  48 6f 73 74 3a 20 6f 6e  GET /a..Host: on"
        ));
        assert!(dump.contains("00000010  65 "));
        assert!(dump.ends_with("e"));

        // SelectAll covers the entire item and out-of-bounds selections clamp safely.
        let _ = result.update(WindowEvent::SelectAll(1));
        assert_eq!(result.panes[1].selection, Some(0..18));
        let _ = result.update(WindowEvent::Select(1, Some(10..999)));
        assert_eq!(result.panes[1].selection, Some(10..18));
        let _ = result.update(WindowEvent::Select(1, Some(50..60)));
        assert_eq!(result.panes[1].selection, None);

        drop(result.view(window::Id::unique(), false));
        drop(result.view(window::Id::unique(), true));
    }

    #[test]
    fn hex_row_formatting_and_column_hit_mapping_align_with_ascii_column() {
        let full = format_hex_row(0, b"0123456789abcdef");
        assert_eq!(
            full,
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  0123456789abcdef"
        );
        let short = format_hex_row(16, b"AB\x00");
        assert_eq!(short.len(), 60 + 3);
        assert!(short.ends_with("AB."));
        // Offset column clamps to byte 0, hex bytes map to 0..16, ASCII maps to 0..16.
        assert_eq!(hex_col_to_byte(0, 16), 0);
        assert_eq!(hex_col_to_byte(10, 16), 0);
        assert_eq!(hex_col_to_byte(31, 16), 7);
        assert_eq!(hex_col_to_byte(35, 16), 8);
        assert_eq!(hex_col_to_byte(60, 16), 0);
        assert_eq!(hex_col_to_byte(67, 16), 7);
        assert_eq!(hex_col_to_byte(75, 16), 15);
        assert_eq!(hex_col_to_byte(62, 3), 2);
        assert_eq!(hex_col_to_byte(75, 3), 3);
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_234_567), "1,234,567");
    }

    #[test]
    fn previous_next_difference_navigation_cycles_and_handles_zero_differences() {
        let mut identical = Comparison::new(pair(b"same", b"same"), Mode::Words, true);
        assert!(identical.changes.is_empty());
        let _ = identical.update(WindowEvent::Jump(0, true));
        assert_eq!(identical.panes[0].current, None);
        assert_eq!(identical.panes[1].current, None);

        let mut multi = Comparison::new(
            pair(b"one alpha two beta three", b"one ALPHA two BETA three"),
            Mode::Words,
            true,
        );
        assert_eq!(multi.changes.len(), 2);
        // Next from None -> 0 -> 1 -> wraps to 0.
        let _ = multi.update(WindowEvent::Jump(0, true));
        assert_eq!(
            (multi.panes[0].current, multi.panes[1].current),
            (Some(0), Some(0))
        );
        let _ = multi.update(WindowEvent::Jump(0, true));
        assert_eq!(
            (multi.panes[0].current, multi.panes[1].current),
            (Some(1), Some(1))
        );
        let _ = multi.update(WindowEvent::Jump(0, true));
        assert_eq!(
            (multi.panes[0].current, multi.panes[1].current),
            (Some(0), Some(0))
        );
        // Previous wraps backwards from 0 -> 1 -> 0.
        let _ = multi.update(WindowEvent::Jump(1, false));
        assert_eq!(
            (multi.panes[0].current, multi.panes[1].current),
            (Some(1), Some(1))
        );
        // Unsynced jump only moves the requested pane.
        let _ = multi.update(WindowEvent::Sync(false));
        let _ = multi.update(WindowEvent::Jump(0, false));
        assert_eq!(
            (multi.panes[0].current, multi.panes[1].current),
            (Some(0), Some(1))
        );
    }

    #[test]
    fn synchronized_scrolling_follows_when_enabled_and_stays_independent_when_disabled() {
        let data = b"line\n".repeat(450);
        let mut other = data.clone();
        other[50] = b'L';
        let mut cmp = Comparison::new(pair(&data, &other), Mode::Bytes, false);

        // Unsynced scroll leaves the other pane untouched.
        let _ = cmp.update(WindowEvent::Scroll(0, 180.));
        assert_eq!(cmp.panes[0].y, 180.);
        assert_eq!(cmp.panes[1].y, 0.);

        // Enabling sync aligns pane 1 to pane 0 immediately.
        let _ = cmp.update(WindowEvent::Sync(true));
        assert_eq!(cmp.panes[1].y, 180.);

        // Scrolling either pane updates the opposite pane; NaN/negative values clamp to 0.
        let _ = cmp.update(WindowEvent::Scroll(1, 320.));
        assert_eq!(cmp.panes[0].y, 320.);
        let _ = cmp.update(WindowEvent::Scroll(0, -25.));
        assert_eq!((cmp.panes[0].y, cmp.panes[1].y), (0., 0.));
        let _ = cmp.update(WindowEvent::Scroll(0, f32::NAN));
        assert_eq!((cmp.panes[0].y, cmp.panes[1].y), (0., 0.));

        // Synced page switch advances both panes.
        let _ = cmp.update(WindowEvent::Page(0, 1));
        assert_eq!((cmp.panes[0].page, cmp.panes[1].page), (1, 1));
    }
}
