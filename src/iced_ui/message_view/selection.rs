//! Hit-test the rendered lines inside the scrollable, including soft wraps.
//! Only the line under the pointer needs shaping during a drag.
use super::{Action, FACE, M, Mode, Pane};
use iced::{
    Event, Fill, Font, Length, Point, Rectangle, Renderer, Size, Theme,
    advanced::{
        Clipboard, Layout, Shell, Widget, layout, mouse, renderer,
        text::{self, Paragraph},
        widget::{Tree, tree},
    },
    alignment,
};

pub(super) struct Selection<'a> {
    pub pane: &'a Pane,
    pub response: bool,
}

#[derive(Default)]
struct Drag {
    anchor: Option<usize>,
    click: Option<mouse::Click>,
}

impl Pane {
    fn byte_at(&self, point: Point) -> usize {
        self.text_hit(point).0
    }

    // Dragging can snap to the nearest line end. Hovering needs actual text.
    fn text_hit(&self, point: Point) -> (usize, bool) {
        let row_height = self.row_height();
        // The scrollable already translates the cursor into full document coordinates.
        let index = (point.y / row_height) as usize;
        let Some(line) = self.document.lines.get(index) else {
            return (self.document.text.len(), false);
        };
        let render = self.options.mode == Mode::Render;
        let gutter = self.text_inset();
        let text = &self.document.text[line.range.clone()];
        if point.x <= gutter || text.is_empty() {
            return (line.range.start, false);
        }
        let layout = text::Text {
            content: text,
            bounds: Size::new(f32::INFINITY, row_height),
            size: (self.prefs.editor_size as f32).into(),
            line_height: text::LineHeight::Absolute(row_height.into()),
            font: if render { FACE } else { self.style.font() },
            align_x: text::Alignment::Left,
            align_y: alignment::Vertical::Top,
            shaping: text::Shaping::Advanced,
            wrapping: text::Wrapping::None,
        };
        // Render uses mixed fonts. Shape the exact spans on the hovered row
        // so wide headings and code blocks select the same bytes as displayed.
        let paragraph = if render && !self.document.rendered.is_empty() {
            let spans = self.spans(line.range.clone());
            <Renderer as text::Renderer>::Paragraph::with_spans(
                layout.with_content(spans.as_slice()),
            )
        } else {
            <Renderer as text::Renderer>::Paragraph::with_text(layout)
        };
        let cursor = paragraph
            .hit_test(Point::new(point.x - gutter, row_height / 2.))
            .map_or(text.len(), |hit| hit.cursor());
        (
            line.range.start + text.floor_char_boundary(cursor),
            point.x - gutter < paragraph.min_width(),
        )
    }
}

pub(crate) fn draw_decoded(
    renderer: &mut Renderer,
    theme: &Theme,
    viewport: Rectangle,
    pointer: Point,
    selection: &str,
) {
    use iced::advanced::{Renderer as _, text::Renderer as _};
    if viewport.width < 72. || viewport.height < 30. {
        return;
    }
    let Some(decoded) = kibo::core::message_inspector::hover_decode(selection) else {
        return;
    };
    let mut content = String::from("Decoded: ");
    let display = kibo::core::message_inspector::selection_display(&decoded);
    let mut chars = display.chars();
    content.extend(chars.by_ref().take(300));
    if chars.next().is_some() {
        content.push('…');
    }
    let label = text::Text {
        content,
        bounds: Size::new((viewport.width - 16.).min(440.), viewport.height - 10.),
        size: 13.into(),
        line_height: text::LineHeight::Absolute(17.into()),
        font: Font::MONOSPACE,
        align_x: text::Alignment::Left,
        align_y: alignment::Vertical::Top,
        shaping: text::Shaping::Advanced,
        wrapping: text::Wrapping::WordOrGlyph,
    };
    let size = <Renderer as text::Renderer>::Paragraph::with_text(label.as_ref()).min_bounds();
    let width = (size.width.ceil() + 16.).min(viewport.width);
    let height = (size.height.ceil() + 10.).min(viewport.height);
    let x = pointer.x.min(viewport.x + viewport.width - width);
    let y = if pointer.y + 18. + height <= viewport.y + viewport.height {
        pointer.y + 18.
    } else {
        (pointer.y - height - 6.).max(viewport.y)
    };
    let palette = theme.extended_palette().background;
    let bounds = Rectangle {
        x,
        y,
        width,
        height,
    };
    renderer.fill_quad(
        renderer::Quad {
            bounds,
            border: iced::border::rounded(3)
                .width(1)
                .color(palette.strong.color),
            ..Default::default()
        },
        palette.weak.color,
    );
    renderer.fill_text(label, Point::new(x + 8., y + 5.), palette.weak.text, bounds);
}

impl Widget<M, Theme, Renderer> for Selection<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Fill, Fill)
    }
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Drag>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(Drag::default())
    }
    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        layout::Node::new(limits.max())
    }
    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let pane = self.pane;
        if pane.prefs.hide_decoded_on_hover
            || !matches!(pane.options.mode, Mode::Raw | Mode::Pretty)
            || tree.state.downcast_ref::<Drag>().anchor.is_some()
        {
            return;
        }
        let range = if pane.all_selected && !pane.document.truncated {
            0..pane.document.text.len()
        } else if let Some(range) = &pane.selected_text {
            range.clone()
        } else {
            return;
        };
        if range.len() <= 4096 * 4
            && let Some(pointer) = cursor.position_over(*viewport)
            && let Some(point) = cursor.position_in(layout.bounds())
            && let (at, true) = pane.text_hit(point)
            && (range.start..=range.end).contains(&at)
            && let Some(selection) = pane.document.text.get(range)
        {
            draw_decoded(renderer, theme, *viewport, pointer, selection);
        }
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
        let drag = tree.state.downcast_mut::<Drag>();
        if !self.pane.prefs.hide_decoded_on_hover
            && (self.pane.all_selected || self.pane.selected_text.is_some())
            && matches!(
                event,
                Event::Mouse(CursorMoved { .. } | CursorLeft | ButtonReleased(Left))
            )
        {
            shell.request_redraw();
        }
        let publish = |range| M::Pane(self.response, Action::Select(range));
        let bounds = layout.bounds();
        match event {
            Event::Mouse(ButtonPressed(Left)) if cursor.is_over(*viewport) => {
                let Some(point) = cursor.position_in(bounds) else {
                    return;
                };
                let click = mouse::Click::new(point, Left, drag.click);
                drag.click = Some(click);
                let at = self.pane.byte_at(point);
                let text = &self.pane.document.text;
                let range = match click.kind() {
                    mouse::click::Kind::Single => at..at,
                    mouse::click::Kind::Double => {
                        let boundary = |ch: char| !ch.is_alphanumeric() && ch != '_';
                        let start = text[..at]
                            .rmatch_indices(boundary)
                            .next()
                            .map_or(0, |(i, s)| i + s.len());
                        let end = text[at..].find(boundary).map_or(text.len(), |i| at + i);
                        start..end
                    }
                    mouse::click::Kind::Triple => {
                        let start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                        let end = text[at..].find('\n').map_or(text.len(), |i| at + i);
                        start..end
                    }
                };
                drag.anchor = Some(range.start);
                shell.publish(publish(range));
                shell.capture_event();
            }
            Event::Mouse(CursorMoved { .. }) => {
                if let Some(anchor) = drag.anchor
                    && let Some(point) = cursor.position_from(bounds.position())
                {
                    let at = self.pane.byte_at(point);
                    shell.publish(publish(anchor.min(at)..anchor.max(at)));
                    shell.capture_event();
                }
            }
            Event::Mouse(ButtonReleased(Left)) | Event::Window(iced::window::Event::Unfocused) => {
                drag.anchor = None;
            }
            _ => {}
        }
    }
}
