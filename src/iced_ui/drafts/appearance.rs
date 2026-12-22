//! Repeater formatting is a view of the native Iced editor. Neither the
//! gutter nor syntax highlighting inserts characters into the editable text.
use super::{M, View};
use crate::message_view::{
    ACTIVE, EditorStyle, MATCH, Matches, Syntax, repeater_ink, standard_ink,
};
use iced::{
    Color, Fill, Font, Length, Point, Rectangle, Renderer, Size, Theme,
    advanced::{Layout, Widget, layout, mouse, renderer, text, widget::Tree},
    alignment,
};

pub(super) struct Highlight {
    syntax: Option<Syntax>,
    next: usize,
}

impl text::Highlighter for Highlight {
    type Settings = Option<Syntax>;
    type Highlight = Color;
    type Iterator<'a> = std::vec::IntoIter<(std::ops::Range<usize>, Color)>;

    fn new(settings: &Self::Settings) -> Self {
        Self {
            syntax: *settings,
            next: 0,
        }
    }

    fn update(&mut self, settings: &Self::Settings) {
        *self = Self::new(settings);
    }

    fn current_line(&self) -> usize {
        self.next
    }

    fn change_line(&mut self, line: usize) {
        self.next = self.next.min(line);
    }

    fn highlight_line(&mut self, line: &str) -> Self::Iterator<'_> {
        let mut colors = Vec::new();
        if let Some(syntax) = self.syntax {
            syntax.color_line(self.next, line, 0, &mut colors);
        }
        self.next += 1;
        colors.into_iter()
    }
}

pub(super) fn format(color: &Color, theme: &Theme) -> text::highlighter::Format<Font> {
    text::highlighter::Format {
        color: Some(standard_ink(*color, theme.extended_palette().is_dark)),
        font: None,
    }
}

pub(super) fn draft_format(color: &Color, theme: &Theme) -> text::highlighter::Format<Font> {
    text::highlighter::Format {
        color: Some(repeater_ink(*color, theme.extended_palette().is_dark)),
        font: None,
    }
}

pub(super) fn draft_style(
    theme: &Theme,
    status: iced::widget::text_editor::Status,
) -> iced::widget::text_editor::Style {
    let mut style = iced::widget::text_editor::default(theme, status);
    // The surrounding pane already supplies the separators. Keep the caret
    // and selection visible without drawing a second frame on focus.
    style.border = iced::Border::default();
    style.value = repeater_ink(crate::widgets::INK, theme.extended_palette().is_dark);
    style
}

#[test]
fn draft_form_values_use_the_same_ink_as_plain_header_values() {
    use iced::advanced::text::Highlighter;
    use iced::widget::text_editor::Status;

    let headers = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
    let body = "name=Café";
    let mut highlighter = Highlight::new(&Some(Syntax::new(headers, body, false)));
    for line in headers.lines() {
        let _ = highlighter.highlight_line(line);
    }
    let tokens: Vec<_> = highlighter.highlight_line(body).collect();
    assert_eq!(tokens.len(), 2);
    for theme in [Theme::Light, Theme::Dark] {
        let key = draft_format(&tokens[0].1, &theme).color;
        let value = draft_format(&tokens[1].1, &theme).color;
        assert_ne!(key, value);
        assert_eq!(value, Some(draft_style(&theme, Status::Active).value));
    }
}

#[test]
fn draft_focus_has_no_border_in_both_themes() {
    use iced::widget::text_editor::{self, Status};
    for theme in [Theme::Light, Theme::Dark] {
        for status in [
            Status::Active,
            Status::Hovered,
            Status::Focused { is_hovered: false },
            Status::Focused { is_hovered: true },
        ] {
            let style = draft_style(&theme, status);
            assert_eq!(style.border.width, 0.);
            assert_eq!(
                style.selection,
                text_editor::default(&theme, status).selection
            );
        }
    }
}

pub(super) struct Overlay<'a> {
    pub style: EditorStyle,
    matches: &'a Matches,
    starts: &'a [usize],
    pub width: f32,
    pub endings: bool,
    size: f32,
    empty: bool,
    preview_selection: bool,
}

impl<'a> Overlay<'a> {
    pub(super) fn new(
        content: &iced::widget::text_editor::Content,
        prefs: &crate::settings::Preferences,
        matches: &'a Matches,
        starts: &'a [usize],
        endings: bool,
        style: EditorStyle,
    ) -> Self {
        Self {
            style,
            matches,
            starts,
            endings,
            width: if prefs.line_numbers {
                style.gutter(content.line_count(), prefs.editor_size)
            } else {
                0.
            },
            size: prefs.editor_size as f32,
            empty: content.is_empty(),
            preview_selection: !prefs.hide_decoded_on_hover && content.cursor().selection.is_some(),
        }
    }

    pub(super) fn view(self) -> View<'a> {
        iced::Element::new(self)
    }
}

impl Widget<M, Theme, Renderer> for Overlay<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Fill, Fill)
    }

    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn update(
        &mut self,
        _: &mut Tree,
        event: &iced::Event,
        _: Layout<'_>,
        _: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn iced::advanced::Clipboard,
        shell: &mut iced::advanced::Shell<'_, M>,
        _: &Rectangle,
    ) {
        if self.preview_selection
            && matches!(
                event,
                iced::Event::Mouse(mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft)
            )
        {
            shell.request_redraw();
        }
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::{
            Renderer as _,
            text::{Renderer as _, editor::Editor as _},
        };
        let bounds = layout.bounds();
        let Some(clip) = bounds.intersection(viewport) else {
            return;
        };
        let dark = theme.extended_palette().is_dark;
        let grey = if dark { 138 } else { 120 };
        let rule = if dark { 74 } else { 221 };
        if self.width > 0. {
            renderer.fill_quad(
                renderer::Quad {
                    bounds: Rectangle {
                        x: bounds.x + self.width - 1.,
                        width: 1.,
                        ..bounds
                    },
                    ..Default::default()
                },
                Color::from_rgb8(rule, rule, rule),
            );
        }
        let origin = Point::new(bounds.x + self.width + self.style.gap(), bounds.y);
        let editor = renderer.editor_at(origin);
        let number = |renderer: &mut Renderer, n: usize, y: f32, h: f32| {
            if self.width == 0. || n == 0 {
                return;
            }
            renderer.fill_text(
                text::Text {
                    content: n.to_string(),
                    bounds: Size::new(self.width, h),
                    size: self.style.number_size(self.size).into(),
                    line_height: text::LineHeight::Absolute(h.into()),
                    font: self.style.font(),
                    align_x: text::Alignment::Right,
                    align_y: alignment::Vertical::Top,
                    shaping: text::Shaping::Basic,
                    wrapping: text::Wrapping::None,
                },
                Point::new(bounds.x + self.width - 5., origin.y + y),
                Color::from_rgb8(grey, grey, grey),
                bounds,
            );
        };
        let band = |renderer: &mut Renderer, top: f32, height: f32| {
            let row = Rectangle {
                x: bounds.x + self.width,
                y: origin.y + top,
                width: (bounds.width - self.width).max(0.),
                height,
            };
            if let Some(bounds) = row.intersection(&clip) {
                let color = match (self.style, dark) {
                    (EditorStyle::Repeater, false) => Color::from_rgba8(61, 95, 130, 0.07),
                    (EditorStyle::Repeater, true) => Color::from_rgba8(175, 201, 226, 0.08),
                    (_, _) => Color {
                        a: 0.075,
                        ..if dark { Color::WHITE } else { Color::BLACK }
                    },
                };
                renderer.fill_quad(
                    renderer::Quad {
                        bounds,
                        ..Default::default()
                    },
                    color,
                );
            }
        };
        if self.empty {
            let h = self.style.line_height(self.size);
            number(renderer, 1, 0., h);
            band(renderer, 0., h);
            return;
        }
        let Some(editor) = editor else {
            return;
        };
        let caret = editor.cursor().position;
        let hits = &self.matches.ranges;
        let active = self.matches.active.and_then(|i| hits.get(i));
        let area = Rectangle::new(
            origin,
            Size::new(
                (bounds.width - self.width - 2. * self.style.gap()).max(0.),
                bounds.height,
            ),
        );
        let Some(visible) = area.intersection(&clip) else {
            return;
        };
        // All decorations share the editor's actual visible rows. Glyph
        // offsets are UTF-8 byte indices within a logical line, even after wrap.
        for run in editor.buffer().layout_runs() {
            let line = run.line_i;
            if run.glyphs.is_empty() || run.glyphs.iter().any(|g| g.start == 0) {
                number(renderer, line + 1, run.line_top, run.line_height);
            }
            if line == caret.line
                && (run.glyphs.is_empty()
                    || run.glyphs.iter().any(|g| {
                        g.start == caret.column
                            || (g.end == caret.column && caret.column == run.text.len())
                    }))
            {
                band(renderer, run.line_top, run.line_height);
            }
            // A soft wrap has no terminator. Only the final visual row of a
            // terminated line gets a mark, including the empty HTTP separator.
            if self.endings
                && line + 1 < editor.line_count()
                && (run.text.is_empty() || run.glyphs.iter().any(|g| g.end == run.text.len()))
                && let Some(row) = editor.line(line)
            {
                let mark = match row.ending.as_str() {
                    "\r\n" => "␍␊",
                    "\n\r" => "␊␍",
                    "\r" => "␍",
                    _ => "␊",
                };
                let x = run.glyphs.iter().fold(run.line_w, |x, g| x.max(g.x + g.w));
                renderer.fill_text(
                    text::Text {
                        content: mark.to_owned(),
                        bounds: Size::new(self.size * 2.5, run.line_height),
                        size: self.size.into(),
                        line_height: text::LineHeight::Absolute(run.line_height.into()),
                        font: Font::MONOSPACE,
                        align_x: text::Alignment::Left,
                        align_y: alignment::Vertical::Top,
                        shaping: text::Shaping::Advanced,
                        wrapping: text::Wrapping::None,
                    },
                    Point::new(origin.x + x + 2., origin.y + run.line_top),
                    Color::from_rgb8(grey, grey, grey),
                    visible,
                );
            }
            let Some(&base) = self.starts.get(line) else {
                continue;
            };
            for glyph in run.glyphs {
                let rect = Rectangle {
                    x: origin.x + glyph.x,
                    y: origin.y + run.line_top,
                    width: glyph.w,
                    height: run.line_height,
                };
                let Some(bounds) = rect.intersection(&visible) else {
                    continue;
                };
                let start = base + glyph.start;
                let end = base + glyph.end;
                let i = hits.partition_point(|hit| hit.end <= start);
                if hits.get(i).is_none_or(|hit| hit.start >= end) {
                    continue;
                }
                let mut color = if active.is_some_and(|hit| hit.start < end && hit.end > start) {
                    ACTIVE
                } else {
                    MATCH
                };
                color.a = if dark { 0.29 } else { 0.46 };
                renderer.fill_quad(
                    renderer::Quad {
                        bounds,
                        ..Default::default()
                    },
                    color,
                );
            }
        }
        if self.preview_selection
            && let Some(pointer) = cursor.position_over(visible)
            && let Some(anchor) = editor.cursor().selection
        {
            // Cap the work before copying a potentially very large selection.
            let (start, end) = if (caret.line, caret.column) < (anchor.line, anchor.column) {
                (caret, anchor)
            } else {
                (anchor, caret)
            };
            let mut bytes = end.column;
            for line in start.line..end.line {
                let Some(row) = editor.line(line) else { return };
                bytes += row.text.len() + row.ending.as_str().len();
                if bytes.saturating_sub(start.column) > 4096 * 4 {
                    return;
                }
            }
            if bytes.saturating_sub(start.column) <= 4096 * 4
                && let text::editor::Selection::Range(rects) = editor.selection()
                && rects
                    .iter()
                    .any(|r| r.contains(pointer - (origin - Point::ORIGIN)))
                && let Some(selection) = editor.copy()
            {
                crate::message_view::draw_decoded(renderer, theme, clip, pointer, &selection);
            }
        }
    }
}
