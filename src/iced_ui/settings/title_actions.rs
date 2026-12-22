use super::*;
use iced::{
    Center, Fill, Point, Rectangle, Renderer, Size, Theme, mouse,
    widget::{Action, canvas, column, *},
};

fn icon(code: &'static str, alt: &'static str, size: f32) -> iced::widget::Text<'static> {
    if code.is_empty() {
        mono(alt).size(size)
    } else {
        glyph(code, alt, size)
    }
}

fn change(value: Change) -> M {
    M::Settings(Event::Change(value))
}

impl App {
    pub(crate) fn title_actions(&self) -> View<'static> {
        let button = |code, name, caption: String, message| {
            tooltip(
                control(
                    container(icon(code, name, 17.)).center_x(27).center_y(36),
                    message,
                    CLEAR,
                )
                .padding(0),
                paper(label(caption), HEAD).padding(6),
                tooltip::Position::Bottom,
            )
            .delay(iced::time::Duration::from_millis(400))
        };
        let mut actions = row![];
        for &item in &self.settings.store.current.title_actions {
            let (code, name) = item.icon();
            let message = match item {
                TitleAction::Browser => M::Toggle(crate::Popup::Browser),
                TitleAction::Palette => M::Toggle(crate::Popup::Palette),
                TitleAction::Search => M::OpenSearch,
            };
            actions = actions.push(button(code, name, item.to_string(), message));
        }
        actions
            .push(button(
                "\u{e713}",
                "⚙",
                "Settings".into(),
                Page::Proxy.open(),
            ))
            .into()
    }
}

const HEIGHT: f32 = 32.;
const GAP: f32 = 4.;
struct Handle {
    index: usize,
    count: usize,
}
impl canvas::Program<M> for Handle {
    type State = Option<f32>;
    fn update(
        &self,
        start: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<M>> {
        use mouse::{Button, Event as Mouse};
        match event {
            canvas::Event::Mouse(Mouse::ButtonPressed(Button::Left)) if cursor.is_over(bounds) => {
                *start = Some(cursor.position()?.y);
                Some(Action::capture())
            }
            canvas::Event::Mouse(Mouse::ButtonReleased(Button::Left)) => {
                let delta =
                    ((cursor.position()?.y - start.take()?) / (HEIGHT + GAP)).round() as isize;
                let to = self.index.saturating_add_signed(delta).min(self.count - 1);
                Some(Action::publish(change(Change::MoveTitle(self.index, to))).and_capture())
            }
            canvas::Event::Mouse(Mouse::CursorLeft)
            | canvas::Event::Window(iced::window::Event::Unfocused) => {
                start.take().map(|_| Action::request_redraw())
            }
            _ => None,
        }
    }
    fn mouse_interaction(
        &self,
        start: &Self::State,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if start.is_some() {
            mouse::Interaction::Grabbing
        } else if cursor.is_over(bounds) {
            mouse::Interaction::Grab
        } else {
            mouse::Interaction::default()
        }
    }
    fn draw(
        &self,
        start: &Self::State,
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let color = surface(
            theme,
            if start.is_some() || cursor.is_over(bounds) {
                ACCENT
            } else {
                INK
            },
        );
        for y in [10., 15., 20.] {
            for x in [8., 13.] {
                frame.fill_rectangle(Point::new(x, y), Size::new(2., 2.), color);
            }
        }
        vec![frame.into_geometry()]
    }
}

pub(super) fn editor(items: &[TitleAction]) -> View<'static> {
    let missing = TitleAction::ALL
        .into_iter()
        .filter(|v| !items.contains(v))
        .collect::<Vec<_>>();
    let mut top = row![
        link("Restore defaults", change(Change::ResetTitle)),
        space().width(Fill)
    ]
    .align_y(Center);
    if !missing.is_empty() {
        top = top.push(
            pick_list(missing, None::<TitleAction>, |a| {
                change(Change::AddTitle(a))
            })
            .text_size(13.5)
            .placeholder("+ Add an action"),
        );
    }
    let mut list = column![top].spacing(GAP).max_width(420);
    for (i, &item) in items.iter().enumerate() {
        let (code, alt) = item.icon();
        let handle = canvas(Handle {
            index: i,
            count: items.len(),
        })
        .width(22)
        .height(HEIGHT);
        let action_button = |name, help: &'static str, action| {
            tooltip(
                control(label(name), change(action), CLEAR).padding([4, 8]),
                paper(label(help), HEAD).padding(5),
                tooltip::Position::Top,
            )
        };
        let up = (i > 0).then(|| action_button("↑", "Move up", Change::MoveTitle(i, i - 1)));
        let down = (i + 1 < items.len())
            .then(|| action_button("↓", "Move down", Change::MoveTitle(i, i + 1)));
        let line = row![
            handle,
            icon(code, alt, 15.),
            label(item.to_string()).width(Fill),
            up,
            down,
            action_button("×", "Remove", Change::RemoveTitle(item))
        ]
        .spacing(6)
        .align_y(Center)
        .height(HEIGHT);
        list = list.push(paper(line, BG).width(Fill));
    }
    list.into()
}
