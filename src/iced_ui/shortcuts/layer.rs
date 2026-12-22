//! Route shortcuts before focused Iced inputs consume built-in editing keys.
//! All layout, focus operations and overlays belong to the original widget.
use super::bindings::{Bindings, Route};
use crate::{App, Message as M, View, edit_menu::EditorTarget};
use iced::{
    Event, Length, Rectangle, Renderer, Size, Theme, Vector,
    advanced::{
        Clipboard, Layout, Shell, Widget, layout, overlay, renderer,
        widget::{Operation, Tree, tree},
    },
    keyboard::{self, Key, key::Named},
    mouse, window,
};

pub(crate) fn wrap<'a>(
    content: View<'a>,
    id: window::Id,
    bindings: &'a Bindings,
    renaming_tab: bool,
    capture_keys: bool,
    main: Option<&'a App>,
    editor: Option<EditorTarget>,
) -> View<'a> {
    iced::Element::new(Layer {
        content,
        id,
        bindings,
        renaming_tab,
        capture_keys,
        main,
        editor,
    })
}
struct Layer<'a> {
    content: View<'a>,
    id: window::Id,
    bindings: &'a Bindings,
    renaming_tab: bool,
    capture_keys: bool,
    main: Option<&'a App>,
    editor: Option<EditorTarget>,
}
impl Widget<M, Theme, Renderer> for Layer<'_> {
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
        if self.renaming_tab {
            let commit = M::CommitTabName;
            match event {
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
                | Event::Touch(iced::touch::Event::FingerPressed { .. }) => {
                    // Let the input resolve focus inside scrolled and wrapped rows.
                    // Commit the old tab before dispatching the click on another one.
                    use iced::advanced::widget::operation;
                    let mut messages = Vec::new();
                    let mut pending = Shell::new(&mut messages);
                    let widget = self.content.as_widget_mut();
                    widget.update(
                        tree,
                        event,
                        layout,
                        cursor,
                        renderer,
                        clipboard,
                        &mut pending,
                        viewport,
                    );
                    let mut focused =
                        operation::focusable::is_focused(crate::widgets::TAB_NAME.into());
                    widget.operate(
                        tree,
                        layout,
                        renderer,
                        &mut operation::black_box(&mut focused),
                    );
                    if !matches!(focused.finish(), operation::Outcome::Some(true)) {
                        shell.publish(commit);
                    }
                    shell.merge(pending, |msg| msg);
                    return;
                }
                Event::Window(window::Event::Unfocused)
                | Event::Mouse(mouse::Event::ButtonPressed(
                    mouse::Button::Right | mouse::Button::Middle,
                )) => shell.publish(commit),
                _ => {}
            }
        }
        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right))
        ) && let Some(point) = cursor.position()
        {
            shell.publish(M::ContextPoint(self.id, point));
        }
        let mut forward = |ev: &Event, shell: &mut Shell<'_, M>| {
            self.content.as_widget_mut().update(
                tree, ev, layout, cursor, renderer, clipboard, shell, viewport,
            )
        };
        let Event::Keyboard(
            press @ keyboard::Event::KeyPressed {
                modifiers, repeat, ..
            },
        ) = event
        else {
            return forward(event, shell);
        };
        if self.capture_keys {
            if !repeat {
                shell.publish(M::Key(self.id, press.clone()));
            }
            shell.capture_event();
            return;
        }
        let route = self.bindings.route(press, self.main.is_some());
        let effective = match &route {
            Route::Original => Some(press),
            Route::Remap(mapped) => Some(mapped),
            _ => None,
        };
        // A held key must not decode multiple layers or delete more lines.
        if *repeat
            && self.main.is_some_and(|app| app.tab == crate::Tab::Repeater)
            && let Some(keyboard::Event::KeyPressed {
                key: Key::Character(k),
                modifiers,
                ..
            }) = effective
            && modifiers.command()
            && !modifiers.alt()
            && !modifiers.shift()
            && k.eq_ignore_ascii_case("d")
        {
            shell.capture_event();
            return;
        }
        // Ctrl+R / Ctrl+I (or their remappings) transfer the displayed Intercept message.
        // Resolve them before the focused editor can consume the keystroke.
        if let Some(app) = self.main
            && app.intercept_page()
            && let Some(keyboard::Event::KeyPressed {
                key: Key::Character(k),
                modifiers,
                ..
            }) = effective
            && modifiers.command()
            && !modifiers.alt()
            && !modifiers.shift()
            && (k.eq_ignore_ascii_case("r") || k.eq_ignore_ascii_case("i"))
        {
            if !repeat {
                let target_msg = if k.eq_ignore_ascii_case("i") {
                    app.intruder_shortcut()
                } else {
                    app.repeater_shortcut()
                };
                shell.publish(M::Hotkey(self.id, Box::new(target_msg)));
            }
            shell.capture_event();
            return;
        }
        let mapped;
        let key = match route {
            Route::Disabled => {
                shell.capture_event();
                return;
            }
            Route::Named(name) => {
                if !repeat {
                    if let Some(target) = self.editor
                        && let Some(command) = target.shortcut(name)
                    {
                        // Only the focused message editor owns its selection.
                        // A search field or a note can have focus in the same pane.
                        use iced::advanced::widget::operation;
                        let mut focused = operation::focusable::is_focused(target.widget().into());
                        self.content.as_widget_mut().operate(
                            tree,
                            layout,
                            renderer,
                            &mut operation::black_box(&mut focused),
                        );
                        if matches!(focused.finish(), operation::Outcome::Some(true)) {
                            shell.publish(M::EditMenu(command));
                        }
                    } else if let Some(app) = self.main {
                        // Resolve against the displayed queue. A listener tick may
                        // change the selected row before App processes the event.
                        shell.publish(M::Hotkey(self.id, Box::new(app.named_shortcut(name))));
                    }
                }
                shell.capture_event();
                return;
            }
            Route::Remap(new) => {
                // TextInput tracks current modifiers independently of KeyPressed.
                if let keyboard::Event::KeyPressed { modifiers, .. } = &new {
                    forward(
                        &Event::Keyboard(keyboard::Event::ModifiersChanged(*modifiers)),
                        shell,
                    );
                }
                mapped = new;
                forward(&Event::Keyboard(mapped.clone()), shell);
                forward(
                    &Event::Keyboard(keyboard::Event::ModifiersChanged(*modifiers)),
                    shell,
                );
                &mapped
            }
            Route::Original => {
                forward(event, shell);
                press
            }
        };
        let navigation = matches!(
            key,
            keyboard::Event::KeyPressed {
                key: Key::Named(Named::ArrowUp | Named::ArrowDown | Named::Escape),
                modifiers, ..
            } if !modifiers.command()
        );
        // The Intercept table handles uncaptured arrows. While editing, a
        // captured arrow moves the caret and must not change the selected row.
        let escape = matches!(
            key,
            keyboard::Event::KeyPressed {
                key: Key::Named(Named::Escape),
                ..
            }
        );
        let intercept = matches!(self.editor, Some(EditorTarget::Intercept(_)));
        if !shell.is_event_captured() || (navigation && (!intercept || escape)) {
            shell.publish(M::Key(self.id, key.clone()));
        }
    }
    fn tag(&self) -> tree::Tag {
        self.content.as_widget().tag()
    }
    fn state(&self) -> tree::State {
        self.content.as_widget().state()
    }
    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }
    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree)
    }
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }
    fn layout(&mut self, t: &mut Tree, r: &Renderer, l: &layout::Limits) -> layout::Node {
        self.content.as_widget_mut().layout(t, r, l)
    }
    fn operate(&mut self, t: &mut Tree, l: Layout<'_>, r: &Renderer, op: &mut dyn Operation) {
        self.content.as_widget_mut().operate(t, l, r, op)
    }
    fn draw(
        &self,
        t: &Tree,
        r: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
    ) {
        let start = std::time::Instant::now();
        self.content.as_widget().draw(t, r, theme, style, l, c, v);
        if self.main.is_some() {
            crate::workers::record_draw(start);
        }
    }
    fn mouse_interaction(
        &self,
        t: &Tree,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
        r: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(t, l, c, v, r)
    }
    fn overlay<'b>(
        &'b mut self,
        t: &'b mut Tree,
        l: Layout<'b>,
        r: &Renderer,
        v: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(t, l, r, v, translation)
    }
}
