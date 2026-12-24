use super::*;
use crate::{App, chat::Exchange, shortcuts::tests::press, tests::TestLayout};
use iced::{keyboard::Modifiers, mouse::Button};
use iced_runtime::{UserInterface, user_interface::Cache};

const COPY_SHORTCUT: &str = if cfg!(target_os = "macos") {
    "Cmd+C"
} else {
    "Ctrl+C"
};

#[derive(Default)]
struct Memory(String);

impl Clipboard for Memory {
    fn read(&self, _: clipboard::Kind) -> Option<String> {
        Some(self.0.clone())
    }

    fn write(&mut self, _: clipboard::Kind, text: String) {
        self.0 = text;
    }
}

struct Chat {
    app: App,
    dock: bool,
    cache: Cache,
    renderer: Renderer,
    clipboard: Memory,
}

impl Chat {
    fn new(dock: bool) -> Self {
        Self::with_reply(dock, "**Hello** and `world`\n\nMore text")
    }

    fn with_reply(dock: bool, reply: &str) -> Self {
        let mut app = App::default();
        app.go(crate::Tab::Chat, 0);
        app.chat.notice_remaining = 0;
        let session = &mut app.chat.sessions[0];
        session.turns.push(Exchange {
            input: "Café ☕\nsecond line".into(),
            output: reply.into(),
            time: "12:30".into(),
            ..Default::default()
        });
        session.sync_rendered();
        Self {
            app,
            dock,
            cache: Cache::new(),
            renderer: crate::tests::renderer(FACE, Pixels(16.)),
            clipboard: Memory::default(),
        }
    }

    fn run(&mut self, at: Point, events: &[Event]) -> TestLayout {
        let view = crate::shortcuts::wrap(
            self.app.chat_view(self.dock),
            self.app.main_window,
            &self.app.settings.store.current.hotkeys,
            false,
            false,
            Some(&self.app),
            None,
        );
        let mut ui = UserInterface::build(
            view,
            Size::new(if self.dock { 360. } else { 1152. }, 760.),
            std::mem::take(&mut self.cache),
            &mut self.renderer,
        );
        let cursor = mouse::Cursor::Available(at);
        let mut messages = vec![];
        let _ = ui.update(
            events,
            cursor,
            &mut self.renderer,
            &mut self.clipboard,
            &mut messages,
        );
        let mut layout = TestLayout::default();
        ui.operate(&self.renderer, &mut layout);
        ui.draw(
            &mut self.renderer,
            &Theme::Light,
            &Default::default(),
            cursor,
        );
        self.cache = ui.into_cache();
        for message in messages {
            match message {
                M::Copy(s) => self.clipboard.0 = s,
                other => {
                    let _ = self.app.update(other);
                }
            }
        }
        layout
    }

    fn click(&mut self, at: Point, button: Button) -> TestLayout {
        self.run(
            at,
            &[
                Event::Mouse(mouse::Event::CursorMoved { position: at }),
                Event::Mouse(mouse::Event::ButtonPressed(button)),
                Event::Mouse(mouse::Event::ButtonReleased(button)),
            ],
        )
    }

    fn drag(&mut self, from: Point, to: Point) {
        self.run(
            from,
            &[Event::Mouse(mouse::Event::ButtonPressed(Button::Left))],
        );
        self.run(
            to,
            &[Event::Mouse(mouse::Event::CursorMoved { position: to })],
        );
        self.run(
            to,
            &[Event::Mouse(mouse::Event::ButtonReleased(Button::Left))],
        );
    }

    fn shortcut(&mut self, key: &str) {
        self.run(
            Point::ORIGIN,
            &[Event::Keyboard(press(key, Modifiers::empty()))],
        );
    }
}

#[test]
fn drag_and_right_click_copy_only_selected_unicode_in_tab_and_dock() {
    for dock in [false, true] {
        let mut chat = Chat::new(dock);
        let layout = chat.run(Point::ORIGIN, &[]);
        let rect = layout.rect("Café ☕\nsecond line", 0);
        let start = Point::new(rect.x + 1., rect.y + 10.);
        chat.drag(Point::new(rect.x + rect.width - 1., start.y), start);
        chat.shortcut("c");
        assert_eq!(chat.clipboard.0, "Café ☕");
        chat.clipboard.0.clear();
        let menu = chat.click(start + Vector::new(12., 0.), Button::Right);
        assert!(!menu.has_exact("Paste"));
        let copy = menu.point(COPY_SHORTCUT, 0);
        chat.click(copy, Button::Left);
        assert_eq!(chat.clipboard.0, "Café ☕");
        assert!(!chat.run(Point::ORIGIN, &[]).has_exact(COPY_SHORTCUT));
    }
}

#[test]
fn switching_sessions_clears_open_menu_and_selection() {
    let mut chat = Chat::new(true);
    let layout = chat.run(Point::ORIGIN, &[]);
    let rect = layout.rect("Café ☕\nsecond line", 0);
    let start = Point::new(rect.x + 1., rect.y + 10.);
    chat.drag(start, rect.center());
    assert!(chat.click(start, Button::Right).has_exact(COPY_SHORTCUT));
    chat.app
        .chat
        .sessions
        .push(Chat::new(true).app.chat.sessions.remove(0));
    chat.app.chat.index = chat.app.chat.sessions.len() - 1;
    assert!(!chat.run(Point::ORIGIN, &[]).has_exact(COPY_SHORTCUT));
    chat.shortcut("c");
    assert!(chat.clipboard.0.is_empty());
}

#[test]
fn drag_across_markdown_paragraphs_copies_visible_text() {
    let mut chat = Chat::new(true);
    let layout = chat.run(Point::ORIGIN, &[]);
    let rect = layout.rect("Assistant", 0);
    let start = Point::new(rect.x + 1., rect.y + rect.height + 20.);
    chat.drag(start, start + Vector::new(160., 32.));
    chat.shortcut("c");
    assert_eq!(chat.clipboard.0, "Hello and world\nMore text");
}

#[test]
fn drag_link_selects_label_but_single_click_still_copies_url() {
    let mut chat = Chat::with_reply(true, "[Example link](https://example.org/)");
    let rect = chat.run(Point::ORIGIN, &[]).rect("Assistant", 0);
    let start = Point::new(rect.x + 1., rect.y + rect.height + 20.);
    chat.drag(start, start + Vector::new(48., 0.));
    assert!(chat.clipboard.0.is_empty());
    chat.shortcut("c");
    assert!(!chat.clipboard.0.is_empty() && "Example link".starts_with(&chat.clipboard.0));
    chat.click(start + Vector::new(9., 0.), Button::Left);
    assert_eq!(chat.clipboard.0, "https://example.org/");
}

#[test]
fn selection_inside_code_block_excludes_header_and_preserves_indentation() {
    let mut chat = Chat::with_reply(true, "```text\nfirst\n  second\n```");
    let layout = chat.run(Point::ORIGIN, &[]);
    let code = layout.rect("Copy code", 0);
    let start = Point::new(
        layout.rect("Assistant", 0).x + 18.,
        code.y + code.height + 32.,
    );
    chat.drag(start, start + Vector::new(100., 18.));
    chat.shortcut("c");
    assert_eq!(chat.clipboard.0, "first\n  second");
}

#[test]
fn composer_menu_and_keyboard_replace_selection_without_sending() {
    let mut chat = Chat::new(true);
    chat.app.chat.sessions[0].editor = text_editor::Content::with_text("first");
    let layout = chat.run(Point::ORIGIN, &[]);
    let at = layout.point("Attach", 0) - Vector::new(0., 48.);
    chat.click(at, Button::Left);
    chat.shortcut("a");
    let menu = chat.click(at, Button::Right);
    let copy = menu.point(COPY_SHORTCUT, 0);
    chat.click(copy, Button::Left);
    assert_eq!(chat.clipboard.0, "first");
    chat.clipboard.0 = "one\ntwo".into();
    let menu = chat.click(at, Button::Right);
    chat.click(menu.point("Paste", 0), Button::Left);
    assert_eq!(chat.app.chat.sessions[0].editor.text(), "one\ntwo");
    chat.shortcut("a");
    chat.clipboard.0.clear();
    chat.shortcut("c");
    assert_eq!(chat.clipboard.0, "one\ntwo");
    chat.clipboard.0 = "last".into();
    chat.shortcut("v");
    assert_eq!(chat.app.chat.sessions[0].editor.text(), "last");
    assert!(chat.app.chat.sessions[0].outgoing.is_none());
}
