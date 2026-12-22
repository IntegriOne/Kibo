//! Local overlay so clipboard access and paste happen only on an explicit click.
use super::*;
use iced::{
    Element, Fill,
    advanced::Overlay,
    widget::{button, column, row},
};

pub(super) struct Menu {
    at: Point,
    copy: Option<String>,
    paste: bool,
    tree: Tree,
}

impl Menu {
    pub fn new(at: Point, copy: Option<String>, paste: bool) -> Self {
        Self {
            at,
            copy: copy.filter(|s| !s.is_empty()),
            paste,
            tree: Tree::empty(),
        }
    }
}

#[derive(Clone, Copy)]
enum Choice {
    Copy,
    Paste,
}

struct Popup<'a> {
    at: Point,
    menu: &'a mut Option<Menu>,
    content: Element<'static, Choice>,
}

pub(super) fn overlay(
    menu: &mut Option<Menu>,
    origin: Point,
) -> Option<overlay::Element<'_, M, Theme, Renderer>> {
    let state = menu.as_mut()?;
    let key = if cfg!(target_os = "macos") {
        "Cmd"
    } else {
        "Ctrl"
    };
    let item = |title: &'static str, shortcut: char, action: Option<Choice>| {
        button(
            row![
                iced::widget::text(title).font(FACE).size(14).width(Fill),
                iced::widget::text(format!("{key}+{shortcut}"))
                    .font(FACE)
                    .size(13),
            ]
            .align_y(iced::Center),
        )
        .style(button::background)
        .padding([6, 10])
        .on_press_maybe(action)
    };
    let mut items = column![item(
        "Copy",
        'C',
        state.copy.is_some().then_some(Choice::Copy)
    )];
    if state.paste {
        items = items.push(item("Paste", 'V', Some(Choice::Paste)));
    }
    let content: Element<'static, Choice> = container(items)
        .width(162)
        .padding(4)
        .style(|theme: &Theme| container::Style {
            background: Some(theme.palette().background.into()),
            border: iced::border::rounded(5)
                .width(1)
                .color(theme.extended_palette().background.strong.color),
            ..Default::default()
        })
        .into();
    state.tree.diff(&content);
    let at = origin + (state.at - Point::ORIGIN);
    Some(overlay::Element::new(Box::new(Popup { at, menu, content })))
}

impl Overlay<M, Theme, Renderer> for Popup<'_> {
    fn layout(&mut self, renderer: &Renderer, size: Size) -> layout::Node {
        let Some(state) = self.menu.as_mut() else {
            return layout::Node::new(Size::ZERO);
        };
        let node = self.content.as_widget_mut().layout(
            &mut state.tree,
            renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        let x = self
            .at
            .x
            .clamp(0., (size.width - node.size().width).max(0.));
        let y = if self.at.y + node.size().height > size.height {
            (self.at.y - node.size().height).max(0.)
        } else {
            self.at.y
        };
        node.move_to(Point::new(x, y))
    }

    fn operate(&mut self, layout: Layout<'_>, renderer: &Renderer, op: &mut dyn Operation) {
        if let Some(state) = self.menu.as_mut() {
            self.content
                .as_widget_mut()
                .operate(&mut state.tree, layout, renderer, op);
        }
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
    ) {
        let Some(state) = self.menu.as_mut() else {
            return;
        };
        let mut choices = vec![];
        let mut local = Shell::new(&mut choices);
        self.content.as_widget_mut().update(
            &mut state.tree,
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            &mut local,
            &layout.bounds(),
        );
        let close = !local.is_empty();
        shell.merge(local, |choice| match choice {
            Choice::Copy => state.copy.clone().map_or(M::Ignore, M::Copy),
            Choice::Paste => clipboard
                .read(clipboard::Kind::Standard)
                .filter(|s| !s.is_empty())
                .map_or(M::Ignore, |s| {
                    msg(Action::Edit(text_editor::Action::Edit(
                        text_editor::Edit::Paste(Arc::new(s)),
                    )))
                }),
        });
        if close {
            *self.menu = None;
            shell.capture_event();
            shell.request_redraw();
        }
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        if let Some(state) = self.menu.as_ref() {
            self.content.as_widget().draw(
                &state.tree,
                renderer,
                theme,
                style,
                layout,
                cursor,
                &layout.bounds(),
            );
        }
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.menu
            .as_ref()
            .map_or(mouse::Interaction::None, |state| {
                self.content.as_widget().mouse_interaction(
                    &state.tree,
                    layout,
                    cursor,
                    &layout.bounds(),
                    renderer,
                )
            })
    }
}
