use super::*;
use iced::{
    Event, Size,
    advanced::{clipboard, mouse, renderer::Headless, widget::Operation},
    futures::StreamExt,
};
use std::{fs::File, path::Path};

#[derive(Default)]
struct Labels(Vec<(String, iced::Point)>);

impl Operation for Labels {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
        visit(self);
    }
    fn text(&mut self, _: Option<&iced::widget::Id>, bounds: iced::Rectangle, value: &str) {
        self.0.push((value.to_owned(), bounds.center()));
    }
}

fn click(app: &mut Preview, name: &str) {
    static RUNTIME: std::sync::LazyLock<iced::executor::Default> =
        std::sync::LazyLock::new(|| iced::executor::Default::new().unwrap());
    let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.));
    let mut tree = iced_runtime::UserInterface::build(
        app.view(),
        Size::new(680., 440.),
        Default::default(),
        &mut renderer,
    );
    let mut labels = Labels::default();
    tree.operate(&renderer, &mut labels);
    let position = labels
        .0
        .iter()
        .find(|(label, _)| label == name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .1;
    let mut messages = vec![];
    let _ = tree.update(
        &[
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
        mouse::Cursor::Available(position),
        &mut renderer,
        &mut clipboard::Null,
        &mut messages,
    );
    drop(tree);
    assert_eq!(messages.len(), 1, "click {name}");
    let mut task = app.update(messages.pop().unwrap());
    while let Some(mut stream) = iced_runtime::task::into_stream(task) {
        let Some(iced_runtime::Action::Output(msg)) = RUNTIME.block_on(stream.next()) else {
            break;
        };
        task = app.update(msg);
    }
}

// Capture the actual widget tree with the software renderer when updating the guide.
fn snapshot(app: &Preview, file: &str) {
    if std::env::var_os("KIBO_LAB_SCREENSHOTS").is_none() {
        return;
    }
    let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.));
    let mut tree = iced_runtime::UserInterface::build(
        app.view(),
        Size::new(680., 440.),
        Default::default(),
        &mut renderer,
    );
    tree.draw(
        &mut renderer,
        &Theme::Light,
        &Default::default(),
        mouse::Cursor::Unavailable,
    );
    let rgba = renderer.screenshot(Size::new(680, 440), 1., iced::Color::WHITE);
    let mut encoder = png::Encoder::new(File::create(file).unwrap(), 680, 440);
    encoder.set_color(png::ColorType::Rgba);
    encoder
        .write_header()
        .unwrap()
        .write_image_data(&rgba)
        .unwrap();
}

#[test]
fn clicks_drive_the_compiled_counter_and_unload_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        std::process::Command::new(env!("CARGO"))
            .args([
                "build",
                "--frozen",
                "--release",
                "--manifest-path",
                "counter/Cargo.toml",
                "--target",
                "wasm32-unknown-unknown",
                "--target-dir"
            ])
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
    let out = dir.path().join("example.kiboext");
    let wasm = dir
        .path()
        .join("wasm32-unknown-unknown/release/counter.wasm");
    let built = Package::pack(Path::new("counter/manifest.json"), &wasm, &out).unwrap();
    let loaded = Package::open(&out).unwrap();
    assert_eq!(loaded.digest, built.digest);
    let mut app = Preview::new(Arc::new(loaded));
    snapshot(&app, "target/review.png");
    click(&mut app, "Install for this session");
    click(&mut app, "Enable");
    assert_eq!(app.value, None);
    click(&mut app, "Reviews");
    assert_eq!(app.value, Some(0));
    click(&mut app, "Add one");
    click(&mut app, "Add one");
    assert_eq!(app.value, Some(2));
    snapshot(&app, "target/tab.png");
    click(&mut app, "Extensions");
    click(&mut app, "Reviews");
    click(&mut app, "Undo one");
    assert_eq!(app.value, Some(1));
    click(&mut app, "Reset");
    assert_eq!(app.value, Some(0));
    let _ = app.update(Message::Action(1));
    let stale = app.generation;
    click(&mut app, "Extensions");
    click(&mut app, "Disable");
    click(&mut app, "Enable");
    let _ = app.update(Message::Open);
    let _ = app.update(Message::Result(stale, Ok(42)));
    assert!(app.busy && app.value.is_none());
    click(&mut app, "Extensions");
    click(&mut app, "Disable");
    click(&mut app, "Uninstall");
    assert!(app.status == Status::Review && app.value.is_none());
}
