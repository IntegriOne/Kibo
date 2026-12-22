//! Read-only tables share Inspector parsing and the pane's search offsets.
use super::*;
use iced::widget::column;
use kibo::core::message_inspector::{RequestFields, headers};

pub(super) fn field_text(mode: Mode, raw: &str) -> String {
    let rows = match mode {
        Mode::Headers => headers(raw),
        Mode::Query => RequestFields::parse(raw).query,
        Mode::Body => RequestFields::parse(raw).body,
        Mode::Cookies => RequestFields::parse(raw).cookies,
        Mode::Attributes => RequestFields::parse(raw).attributes,
        _ => return String::new(),
    };
    // Each record occupies one logical line. Preserve duplicate field names
    // and the original order. Control characters must not create extra rows.
    let mut text = String::new();
    for (name, value) in rows {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&name.replace(['\t', '\r', '\n'], " "));
        text.push('\t');
        text.push_str(&value.replace(['\t', '\r', '\n'], " "));
    }
    text
}

impl Pane {
    // Select the complete field when the user clicks a wrapped continuation.
    pub(super) fn part_cell(&self, range: Range<usize>) -> Range<usize> {
        let text = &self.document.text;
        let start = text[..range.start].rfind('\n').map_or(0, |i| i + 1);
        let end = text[range.start..]
            .find('\n')
            .map_or(text.len(), |i| range.start + i);
        let Some(tab) = text[start..end].find('\t') else {
            return range;
        };
        if range.start <= start + tab {
            start..start + tab
        } else {
            start + tab + 1..end
        }
    }

    fn preferred_name_width(&self) -> f32 {
        (self.table_width * 22. / 82.).clamp(60., 220.)
    }

    fn name_width(&self) -> f32 {
        self.preferred_name_width()
            .max(self.document.widest_name as f32 * self.cell_advance() + 12.)
    }

    fn cell_advance(&self) -> f32 {
        self.prefs.editor_size as f32 * 0.61
    }

    pub(super) fn part_match_x(&self, prefix: &str, continuation: bool) -> f32 {
        // Only the first visual line contains the field name and separator.
        let (left, text) = match prefix.split_once('\t') {
            Some((_, value)) => (self.name_width() + 1., value),
            None if continuation => (self.name_width() + 1., prefix),
            None => (0., prefix),
        };
        let columns = text.chars().map(document::display_columns).sum::<usize>();
        let x = left + 5. + columns as f32 * self.prefs.editor_size as f32 * 0.6;
        if x + 24. > self.table_width {
            (x - self.table_width * 0.4).max(0.)
        } else {
            0.
        }
    }

    pub(super) fn part_columns(&self) -> usize {
        if self.prefs.editor_views[self.side].wraps(self.options.mode) {
            let available = self.table_width - self.preferred_name_width() - 25.;
            (available / self.cell_advance()).max(6.) as usize
        } else {
            usize::MAX
        }
    }

    pub(super) fn parts_table(&self, response: bool) -> View<'_> {
        let height = self.row_height();
        let visible = self.rendered_rows();
        // Size the whole table, including rows outside the virtual viewport.
        let name_width = self.name_width();
        let value_width = (self.document.widest as f32 * self.cell_advance() + 24.).max(64.);
        let width = self.table_width.max(name_width + 1. + value_width);
        let name_ink = if self.style == EditorStyle::Repeater && self.prefs.highlight[self.side] {
            document::NAME
        } else {
            INK
        };
        let mut rows = column![].width(width);
        if visible.start > 0 {
            rows = rows.push(space().height(visible.start as f32 * height));
        }
        for line in &self.document.lines[visible.clone()] {
            let range = line.range.clone();
            let separator = line.number.and_then(|_| {
                self.document.text[range.clone()]
                    .find('\t')
                    .map(|i| range.start + i)
            });
            let name = range.start..separator.unwrap_or(range.start);
            let value = separator.map_or(range.start, |i| i + 1)..range.end;
            let field = |part: Range<usize>, width: Length, ink: Color| -> View<'_> {
                if part.is_empty() {
                    return space().width(width).height(height).into();
                }
                let body = rich_text(self.spans_with_ink(part.clone(), ink))
                    .font(Font::MONOSPACE)
                    .size(self.prefs.editor_size as f32)
                    .wrapping(text::Wrapping::None);
                let inner = container(body).width(Fill).center_y(height).clip(true);
                control(inner, M::Pane(response, Action::Select(part)), WHITE)
                    .width(width)
                    .padding([0, 5])
                    .into()
            };
            rows = rows.push(
                row![
                    field(name, name_width.into(), name_ink),
                    vline(),
                    field(value, Fill, INK)
                ]
                .height(height),
            );
        }
        let remaining = self.document.lines.len() - visible.end;
        if remaining > 0 {
            rows = rows.push(space().height(remaining as f32 * height));
        }
        if self.document.truncated {
            rows = rows.push(label("Only part of this message is shown."));
        } else if self.document.lines.is_empty() {
            rows = rows.push(container(label("No fields in this message.")).padding(10));
        }
        let body = scrollable(rows)
            .direction(scrollable::Direction::Both {
                vertical: Default::default(),
                horizontal: Default::default(),
            })
            .id(self.body_id(response))
            .height(Fill)
            .width(Fill)
            .on_scroll(move |v| {
                M::Pane(
                    response,
                    Action::Scroll {
                        first: (v.absolute_offset().y / height) as usize,
                        rows: (v.bounds().height / height).ceil() as usize + 1,
                        x: v.absolute_offset().x,
                    },
                )
            });
        // Keep the headings visible above the body as the divider moves.
        let remaining_name = name_width - self.table_x;
        let mut headings = row![];
        if remaining_name > 0. {
            headings = headings
                .push(cell("Name", 1, 26).width(remaining_name))
                .push(vline());
        }
        let headings = paper(headings.push(cell("Value", 1, 26)).height(26), HEAD).width(Fill);
        column![headings, body].height(Fill).into()
    }
}
