//! Mouse selection for the rendered transcript and a shared clipboard menu.
//! Keep the original widgets (including links) in charge of drawing and layout.
use super::{Action, Id, M, Session, msg, text_editor};
use crate::{
    View,
    widgets::{FACE, label},
};
use iced::{
    Event, Font, Length, Pixels, Point, Rectangle, Renderer, Size, Theme, Vector,
    advanced::{
        Clipboard, Layout, Renderer as _, Shell, Widget, clipboard,
        graphics::text::{Paragraph, cosmic_text::Cursor},
        layout, mouse, overlay, renderer,
        text::{self, Paragraph as _},
        widget::{Operation, Tree, operation, tree},
    },
    keyboard::{self, Key, key::Named},
    widget::{container, mouse_area, rich_text},
};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    sync::Arc,
};

mod menu;
#[cfg(test)]
mod tests;

type Spans = Arc<[text::Span<'static, String>]>;

enum Content<'a> {
    Plain(&'a str),
    Rich(Spans),
}

struct Block<'a> {
    content: Content<'a>,
    size: Pixels,
    font: Font,
    line_height: text::LineHeight,
    paragraph: OnceCell<Paragraph>,
}

#[derive(Default)]
pub(super) struct Blocks<'a>(RefCell<HashMap<Id, Block<'a>>>);

impl<'a> Blocks<'a> {
    pub fn plain(&self, value: &'a str, size: Pixels, line_height: text::LineHeight) -> View<'a> {
        let body = label(value).size(size).line_height(line_height);
        self.register(body.into(), Content::Plain(value), size, FACE, line_height)
    }

    pub fn rich(
        &self,
        spans: Spans,
        size: Pixels,
        font: Font,
        line_height: text::LineHeight,
    ) -> View<'a> {
        let body = rich_text(spans.clone())
            .size(size)
            .font(font)
            .line_height(line_height)
            .on_link_click(M::Copy);
        self.register(body.into(), Content::Rich(spans), size, font, line_height)
    }

    fn register(
        &self,
        body: View<'a>,
        content: Content<'a>,
        size: Pixels,
        font: Font,
        line_height: text::LineHeight,
    ) -> View<'a> {
        let id = Id::unique();
        self.0.borrow_mut().insert(
            id.clone(),
            Block {
                content,
                size,
                font,
                line_height,
                paragraph: OnceCell::new(),
            },
        );
        mouse_area(container(body).id(id))
            .interaction(mouse::Interaction::Text)
            .into()
    }

    pub fn wrap(self, body: View<'a>, session: &'a Session) -> View<'a> {
        iced::Element::new(Area {
            body,
            session,
            blocks: self.0.into_inner(),
            regions: Vec::new(),
            editor: None,
        })
    }
}

pub(super) fn composer<'a>(body: View<'a>, session: &'a Session, editable: bool) -> View<'a> {
    iced::Element::new(Area {
        body,
        session,
        blocks: HashMap::new(),
        regions: Vec::new(),
        editor: Some(editable),
    })
}

// Use the actual laid-out positions. Only shape paragraphs touched by selection,
// including their inline fonts and the renderer's UTF-8 cursor boundaries.
struct Region {
    id: Id,
    bounds: Rectangle,
    clip: Rectangle,
}

struct Locate<'a, 'b> {
    blocks: &'a mut HashMap<Id, Block<'b>>,
    regions: &'a mut Vec<Region>,
    clip: Rectangle,
    offset: Vector,
    nested: Option<(Rectangle, Vector)>,
}

impl Operation for Locate<'_, '_> {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
        let saved = (self.clip, self.offset);
        if let Some((clip, offset)) = self.nested.take() {
            self.clip = clip;
            self.offset = offset;
        }
        visit(self);
        (self.clip, self.offset) = saved;
    }

    fn scrollable(
        &mut self,
        _: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        offset: Vector,
        _: &mut dyn operation::Scrollable,
    ) {
        // Code and tables have a horizontal scrollable inside the transcript.
        self.nested = Some((
            self.clip
                .intersection(&(bounds - self.offset))
                .unwrap_or_default(),
            self.offset + offset,
        ));
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if let Some(id) = id
            && let Some(block) = self.blocks.get_mut(id)
        {
            if let Some(paragraph) = block.paragraph.get_mut()
                && paragraph.buffer().size().0 != Some(bounds.width)
            {
                paragraph.resize(Size::new(bounds.width, f32::INFINITY));
            }
            self.regions.push(Region {
                id: id.clone(),
                bounds: bounds - self.offset,
                clip: self.clip,
            });
        }
    }
}

type Position = (usize, Cursor);

#[derive(Default)]
struct State {
    key: Option<(Id, usize)>,
    anchor: Option<Position>,
    head: Option<Position>,
    dragging: bool,
    menu: Option<menu::Menu>,
}

impl State {
    fn range(&self) -> Option<(Position, Position)> {
        let (a, b) = (self.anchor?, self.head?);
        ((a.0, a.1.line, a.1.index) != (b.0, b.1.line, b.1.index)).then_some((a.min(b), a.max(b)))
    }
}

struct Area<'a> {
    body: View<'a>,
    session: &'a Session,
    blocks: HashMap<Id, Block<'a>>,
    regions: Vec<Region>,
    editor: Option<bool>,
}

impl Area<'_> {
    fn locate(&mut self, tree: &mut Tree, layout: Layout<'_>, renderer: &Renderer) {
        self.regions.clear();
        self.body.as_widget_mut().operate(
            tree,
            layout,
            renderer,
            &mut Locate {
                blocks: &mut self.blocks,
                regions: &mut self.regions,
                clip: Rectangle::with_size(layout.bounds().size()),
                offset: layout.position() - Point::ORIGIN,
                nested: None,
            },
        );
    }

    fn paragraph(&self, region: &Region) -> &Paragraph {
        let block = &self.blocks[&region.id];
        block.paragraph.get_or_init(|| {
            let style = text::Text {
                content: (),
                bounds: Size::new(region.bounds.width, f32::INFINITY),
                size: block.size,
                font: block.font,
                line_height: block.line_height,
                align_x: text::Alignment::Left,
                align_y: iced::alignment::Vertical::Top,
                shaping: text::Shaping::default(),
                wrapping: text::Wrapping::default(),
            };
            match &block.content {
                Content::Plain(value) => Paragraph::with_text(style.with_content(*value)),
                Content::Rich(spans) => Paragraph::with_spans(style.with_content(spans.as_ref())),
            }
        })
    }

    fn hit(&self, point: Point, snap: bool) -> Option<Position> {
        // Dragging past a short line still selects that line, even when the
        // previous, longer paragraph is closer to the pointer horizontally.
        let vertical_gap = |r: Rectangle| (point.y - point.y.clamp(r.y, r.y + r.height)).abs();
        let (i, region) = self
            .regions
            .iter()
            .enumerate()
            .filter(|(_, r)| snap || (r.bounds.contains(point) && r.clip.contains(point)))
            .min_by(|(_, a), (_, b)| {
                vertical_gap(a.bounds)
                    .total_cmp(&vertical_gap(b.bounds))
                    .then_with(|| {
                        a.bounds
                            .distance(point)
                            .total_cmp(&b.bounds.distance(point))
                    })
            })?;
        let local = point - region.bounds.position();
        let buffer = self.paragraph(region).buffer();
        let cursor = if local.y < 0. {
            Cursor::default()
        } else if local.y >= region.bounds.height {
            last(buffer)
        } else {
            buffer.hit(local.x, local.y)?
        };
        Some((i, cursor))
    }

    fn selected(&self, (start, end): (Position, Position)) -> String {
        let mut output = String::new();
        for i in start.0..=end.0 {
            let buffer = self.paragraph(&self.regions[i]).buffer();
            let from = if i == start.0 {
                start.1
            } else {
                Cursor::default()
            };
            let to = if i == end.0 { end.1 } else { last(buffer) };
            for (line, row) in buffer
                .lines
                .iter()
                .enumerate()
                .take(to.line + 1)
                .skip(from.line)
            {
                if i != start.0 || line != from.line {
                    output.push('\n');
                }
                let a = if line == from.line { from.index } else { 0 };
                let b = if line == to.line {
                    to.index
                } else {
                    row.text().len()
                };
                if let Some(text) = row.text().get(a..b) {
                    output.push_str(text);
                }
            }
        }
        output
    }
}

fn last(buffer: &iced::advanced::graphics::text::cosmic_text::Buffer) -> Cursor {
    Cursor::new(
        buffer.lines.len().saturating_sub(1),
        buffer.lines.last().map_or(0, |line| line.text().len()),
    )
}

impl Widget<M, Theme, Renderer> for Area<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.body)]
    }
    fn diff(&self, tree: &mut Tree) {
        tree.children[0].diff(&self.body);
    }
    fn size(&self) -> Size<Length> {
        self.body.as_widget().size()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<State>();
        let key = (self.session.editor_id.clone(), self.session.first_rendered);
        if state.key.as_ref() != Some(&key) {
            *state = State {
                key: Some(key),
                ..State::default()
            };
        }
        let child = &mut tree.children[0];
        let node = self.body.as_widget_mut().layout(child, renderer, limits);
        if state.anchor.is_some() {
            self.locate(child, Layout::new(&node), renderer);
            if state
                .anchor
                .max(state.head)
                .is_some_and(|(i, _)| i >= self.regions.len())
            {
                state.anchor = None;
                state.head = None;
                state.dragging = false;
                state.menu = None;
            }
        }
        node
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        op: &mut dyn Operation,
    ) {
        self.body
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, op)
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        use mouse::{Button, Event as Mouse};
        let mut cursor = cursor;
        let state = tree.state.downcast_mut::<State>();
        let child = &mut tree.children[0];
        let point = cursor.position_in(layout.bounds());
        if state.menu.is_some()
            && matches!(
                event,
                Event::Mouse(Mouse::ButtonPressed(_) | Mouse::WheelScrolled { .. })
                    | Event::Window(iced::window::Event::Unfocused)
                    | Event::Keyboard(keyboard::Event::KeyPressed { .. })
            )
        {
            state.menu = None;
            shell.request_redraw();
            if matches!(
                event,
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Named(Named::Escape),
                    ..
                })
            ) {
                shell.capture_event();
                return;
            }
        }
        match event {
            Event::Mouse(Mouse::ButtonPressed(button @ (Button::Left | Button::Right))) => {
                if self.editor.is_none() && point.is_some() {
                    self.locate(child, layout, renderer);
                }
                let hit = point.and_then(|p| self.hit(p, false));
                if *button == Button::Right
                    && let Some(p) = point
                    && (self.editor.is_some() || hit.is_some())
                {
                    let copy = if let Some(editable) = self.editor {
                        if editable {
                            shell.publish(msg(Action::FocusComposer));
                        }
                        self.session.editor.selection()
                    } else if let Some((i, pos)) = hit {
                        let range = state
                            .range()
                            .filter(|(start, end)| *start <= (i, pos) && (i, pos) <= *end);
                        Some(self.selected(range.unwrap_or_else(|| {
                            state.anchor = None;
                            state.head = None;
                            (
                                (i, Cursor::default()),
                                (i, last(self.paragraph(&self.regions[i]).buffer())),
                            )
                        })))
                    } else {
                        None
                    };
                    state.menu = Some(menu::Menu::new(p, copy, self.editor == Some(true)));
                    state.dragging = false;
                    shell.capture_event();
                    shell.invalidate_layout();
                    shell.request_redraw();
                    return;
                }
                if state.anchor.is_some() {
                    shell.request_redraw();
                }
                state.anchor = hit.filter(|_| *button == Button::Left);
                state.head = state.anchor;
                state.dragging = state.anchor.is_some();
            }
            Event::Mouse(Mouse::CursorMoved { .. } | Mouse::ButtonReleased(Button::Left))
                if state.dragging =>
            {
                if let Some(p) = cursor.position_from(layout.position()) {
                    state.head = self.hit(p, true);
                }
                if matches!(event, Event::Mouse(Mouse::ButtonReleased(_))) {
                    state.dragging = false;
                    if state.range().is_none() {
                        state.anchor = None;
                    }
                }
                shell.request_redraw();
                if state.range().is_some() {
                    // Release the pressed link without activating it after a drag.
                    shell.capture_event();
                    if state.dragging {
                        return;
                    }
                    cursor = mouse::Cursor::Unavailable;
                }
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Character(k),
                modifiers,
                ..
            }) if modifiers.command()
                && !modifiers.alt()
                && !modifiers.shift()
                && k.eq_ignore_ascii_case("c")
                && let Some(range) = state.range() =>
            {
                clipboard.write(clipboard::Kind::Standard, self.selected(range));
                shell.capture_event();
                return;
            }
            Event::Window(iced::window::Event::Unfocused) => state.dragging = false,
            _ => {}
        }
        self.body.as_widget_mut().update(
            child, event, layout, cursor, renderer, clipboard, shell, viewport,
        );
        if state.anchor.is_some() && matches!(event, Event::Mouse(Mouse::WheelScrolled { .. })) {
            self.locate(child, layout, renderer);
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.body.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
        let Some((start, end)) = tree.state.downcast_ref::<State>().range() else {
            return;
        };
        let origin = layout.position() - Point::ORIGIN;
        let color = theme.palette().primary.scale_alpha(0.32);
        for i in start.0..=end.0 {
            let region = &self.regions[i];
            let Some(clip) = (region.clip + origin).intersection(viewport) else {
                continue;
            };
            let bounds = region.bounds + origin;
            if !bounds.intersects(&clip) {
                continue;
            }
            let buffer = self.paragraph(region).buffer();
            let a = if i == start.0 {
                start.1
            } else {
                Cursor::default()
            };
            let b = if i == end.0 { end.1 } else { last(buffer) };
            for run in buffer.layout_runs() {
                if let Some((x, width)) = run.highlight(a, b) {
                    let rect = Rectangle {
                        x: bounds.x + x,
                        y: bounds.y + run.line_top,
                        width,
                        height: run.line_height,
                    };
                    if let Some(bounds) = rect.intersection(&clip) {
                        renderer.fill_quad(
                            renderer::Quad {
                                bounds,
                                ..Default::default()
                            },
                            color,
                        );
                    }
                }
            }
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.body.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        if let Some(menu) = menu::overlay(&mut state.menu, layout.position() + translation) {
            return Some(menu);
        }
        self.body.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}
