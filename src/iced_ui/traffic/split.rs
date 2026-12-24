//! Native Iced dividers. Each drag starts with the actual fitted size, so
//! reversing direction after resizing a window never uses a stale preference.
use super::{App, Event as E, M, Tab, View};
use crate::widgets::*;
use iced::{
    Fill, Point, Rectangle, Renderer, Size, Theme, mouse,
    widget::{Action, canvas},
};

pub(crate) const GAP: f32 = 5.;
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Part {
    Bottom,
    Advisory,
    Rows,
    Intercept,
    Collections,
    Notes,
    Inspector,
    Tree,
    Issues,
}
#[derive(Default)]
pub(super) struct Sizes {
    pub(super) bottom: Option<f32>,
    pub(super) advisory: Option<f32>,
    pub(super) intercept_height: Option<f32>,
    rows: [Option<f32>; Tab::ALL.len()],
    collections: Option<f32>,
    notes: Option<f32>,
    inspector: [Option<f32>; Tab::ALL.len()],
    tree: Option<f32>,
    issues: Option<f32>,
}
impl Sizes {
    pub fn set(&mut self, tab: Tab, part: Part, value: Option<f32>) {
        let slot = match part {
            Part::Bottom => &mut self.bottom,
            Part::Advisory => &mut self.advisory,
            Part::Intercept => &mut self.intercept_height,
            Part::Rows => &mut self.rows[tab as usize],
            Part::Collections => &mut self.collections,
            Part::Notes => &mut self.notes,
            Part::Inspector => &mut self.inspector[tab as usize],
            Part::Tree => &mut self.tree,
            Part::Issues => &mut self.issues,
        };
        *slot = value.map(|v| v.round().max(0.));
    }
    pub fn inspector(&self, tab: Tab, available: f32, default: f32) -> f32 {
        let min = if tab == Tab::Target { 226. } else { 190. };
        self.inspector[tab as usize]
            .unwrap_or(default)
            .clamp(min, (available - 445.).max(min))
    }
    pub fn sites(&self, w: f32, show: bool) -> (f32, Option<f32>) {
        let max = w - 438. - 2. * GAP;
        let tree = self
            .tree
            .unwrap_or((w * 0.18).clamp(155., 338.))
            .clamp(145., (max - if show { 235. } else { 0. }).max(145.));
        let issues = show.then(|| {
            self.issues
                .unwrap_or((w * 0.245).clamp(235., 500.))
                .clamp(235., (max - tree).max(235.))
        });
        (tree, issues)
    }
}
impl App {
    pub(super) fn collection_width(&self) -> f32 {
        let w = self.width / self.zoom;
        self.traffic
            .sizes
            .collections
            .unwrap_or((w - 855.).clamp(204., 383.))
            .clamp(200., (w - 620.).max(200.))
    }
    pub(super) fn notes_height(&self) -> f32 {
        let h = self.workspace_height();
        self.traffic
            .sizes
            .notes
            .unwrap_or((h * 0.12).clamp(57., 158.))
            .clamp(48., (h - 530.).max(67.))
    }
    pub(super) fn rows_height(&self, has_paging: bool) -> f32 {
        let h = self.workspace_height();
        let short = h < 680.;
        let stacked = self.traffic.layout == crate::message_view::Layout::Stacked;
        let desired = match self.tab {
            Tab::Proxy if self.page() == 2 => (h - 170.) * 0.38 - 26.,
            Tab::Organizer => h * 0.245,
            Tab::Target => h * 0.165,
            _ => h * 0.22,
        };
        let chrome = match self.tab {
            Tab::Organizer => (if short { 229. } else { 265. }) + self.notes_height(),
            Tab::Target => 255.,
            Tab::Dashboard => 315.,
            _ => 245.,
        };
        let extra = if has_paging { 26. } else { 0. };
        let viewer = if stacked {
            195.
        } else if short {
            148.
        } else {
            180.
        };
        let max = (h - chrome - extra - viewer).max(if stacked { 40. } else { 69. });
        self.traffic.sizes.rows[self.tab as usize]
            .unwrap_or(desired)
            .clamp(32., max)
    }
}

struct Divider {
    on_resize: Box<dyn Fn(Option<f32>) -> M>,
    value: f32,
    horizontal: bool,
    reverse: bool,
}
impl Divider {
    fn position(&self, p: Point) -> f32 {
        let v = if self.horizontal { p.y } else { p.x };
        if self.reverse { -v } else { v }
    }
    fn change(&self, value: Option<f32>) -> Action<M> {
        Action::publish((self.on_resize)(value)).and_capture()
    }
}
impl canvas::Program<M> for Divider {
    type State = Option<f32>;
    fn update(
        &self,
        drag: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<M>> {
        use mouse::{Button, Event as Mouse};
        match event {
            canvas::Event::Mouse(Mouse::ButtonPressed(Button::Left)) if cursor.is_over(bounds) => {
                *drag = Some(self.value - self.position(cursor.position()?));
                Some(Action::capture())
            }
            canvas::Event::Mouse(Mouse::CursorMoved { position }) => {
                let start = (*drag)?;
                Some(self.change(Some(start + self.position(*position))))
            }
            canvas::Event::Mouse(Mouse::ButtonPressed(Button::Right)) if cursor.is_over(bounds) => {
                *drag = None;
                Some(self.change(None))
            }
            canvas::Event::Mouse(Mouse::ButtonReleased(Button::Left) | Mouse::CursorLeft)
            | canvas::Event::Window(iced::window::Event::Unfocused) => {
                drag.take().map(|_| Action::request_redraw())
            }
            _ => None,
        }
    }
    fn mouse_interaction(
        &self,
        drag: &Self::State,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if drag.is_none() && !cursor.is_over(bounds) {
            mouse::Interaction::default()
        } else if self.horizontal {
            mouse::Interaction::ResizingVertically
        } else {
            mouse::Interaction::ResizingHorizontally
        }
    }
    fn draw(
        &self,
        drag: &Self::State,
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let hot = drag.is_some() || cursor.is_over(bounds);
        let thick = if hot { 2. } else { 1. };
        let offset = if hot { 1.5 } else { 2. };
        let (origin, size) = if self.horizontal {
            (Point::new(0., offset), Size::new(bounds.width, thick))
        } else {
            (Point::new(offset, 0.), Size::new(thick, bounds.height))
        };
        frame.fill_rectangle(origin, size, surface(theme, if hot { ACCENT } else { LINE }));
        vec![frame.into_geometry()]
    }
}
pub(super) fn divider(part: Part, value: f32, reverse: bool) -> View<'static> {
    let horizontal = matches!(
        part,
        Part::Rows | Part::Intercept | Part::Notes | Part::Bottom
    );
    resize_handle(value, horizontal, reverse, move |v| {
        M::Traffic(E::Resize(part, v))
    })
}

pub(super) const COL_GAP: f32 = 5.;

pub(super) fn column_divider(
    value: f32,
    on_resize: impl Fn(Option<f32>) -> M + 'static,
) -> View<'static> {
    canvas(Divider {
        on_resize: Box::new(on_resize),
        value,
        horizontal: false,
        reverse: false,
    })
    .width(COL_GAP)
    .height(Fill)
    .into()
}

pub(crate) fn resize_handle(
    value: f32,
    horizontal: bool,
    reverse: bool,
    on_resize: impl Fn(Option<f32>) -> M + 'static,
) -> View<'static> {
    let widget = canvas(Divider {
        on_resize: Box::new(on_resize),
        value,
        horizontal,
        reverse,
    });
    if horizontal {
        widget.width(Fill).height(GAP)
    } else {
        widget.width(GAP).height(Fill)
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::widget::canvas::Program;
    use mouse::{Button, Event};

    #[test]
    fn bottom_panel_grows_on_drag_up_and_right_click_restores_default() {
        let divider = Divider {
            on_resize: Box::new(|v| M::Traffic(E::Resize(Part::Notes, v))),
            value: 100.,
            horizontal: true,
            reverse: true,
        };
        let bounds = Rectangle::new(Point::new(0., 200.), Size::new(700., GAP));
        let cursor = mouse::Cursor::Available(Point::new(10., 202.));
        let mut state = None;
        let mut send =
            |event| divider.update(&mut state, &canvas::Event::Mouse(event), bounds, cursor);
        let drag = Event::CursorMoved {
            position: Point::new(10., 172.),
        };
        assert!(send(drag).is_none());
        assert!(send(Event::ButtonPressed(Button::Left)).is_some());
        let msg = send(drag).unwrap().into_inner().0;
        assert!(matches!(msg, Some(M::Traffic(E::Resize(Part::Notes, Some(v)))) if v == 130.));
        assert!(send(Event::ButtonReleased(Button::Left)).is_some());
        assert!(send(drag).is_none());
        let reset = send(Event::ButtonPressed(Button::Right))
            .unwrap()
            .into_inner()
            .0;
        assert!(matches!(
            reset,
            Some(M::Traffic(E::Resize(Part::Notes, None)))
        ));
    }

    #[test]
    fn wide_tree_leaves_room_to_reopen_inspector() {
        let mut app = crate::traffic::tests::sample();
        app.width = 1500.;
        app.traffic.sizes.set(Tab::Target, Part::Tree, Some(1400.));
        assert!(app.history_width() < 570.);
        let _ = app.update(M::Traffic(E::Inspector));
        assert!(app.message_layout().1.is_some());
    }
}
