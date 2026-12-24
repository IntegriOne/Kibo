use super::*;
use crate::schema::Node;
use iced::{
    Event, Rectangle, Size,
    advanced::{clipboard, mouse, renderer::Headless, widget::Operation},
    futures::StreamExt,
};
use serde_json::json;
use std::fs;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/extensions")
        .join(name)
}

fn demo() -> App {
    let app = App::start(&[fixture("reading-room"), fixture("workshop")]);
    assert!(app.error.is_none(), "{:?}", app.error);
    assert_eq!(app.panels.len(), 2);
    app
}

fn root(app: &App) -> &Node {
    let p = app.current().unwrap();
    &p.manifest.tab.views[p.route.page].root
}

fn value<'a>(app: &'a App, id: &str) -> &'a str {
    match root(app).find(id).unwrap() {
        Node::Input { value, .. } => value,
        _ => panic!("expected input"),
    }
}

fn edit(app: &mut App, id: &str, action: Edit) {
    let route = app.current().unwrap().route;
    let _ = app.update(Message::Edit(route, id.to_string(), action));
}

fn drive(app: &mut App, message: Message) {
    static RUNTIME: std::sync::LazyLock<iced::executor::Default> =
        std::sync::LazyLock::new(|| iced::executor::Default::new().unwrap());
    let mut task = app.update(message);
    while let Some(mut stream) = iced_runtime::task::into_stream(task) {
        let Some(iced_runtime::Action::Output(next)) = RUNTIME.block_on(stream.next()) else {
            break;
        };
        task = app.update(next);
    }
}

#[derive(Default)]
struct Labels(Vec<(String, Rectangle)>);

impl Operation for Labels {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
        visit(self);
    }
    fn text(&mut self, _: Option<&iced::widget::Id>, bounds: Rectangle, value: &str) {
        self.0.push((value.to_owned(), bounds));
    }
}

fn renderer() -> iced::Renderer {
    iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(ui::FACE, iced::Pixels(16.)))
}

fn labels(app: &App) -> Labels {
    let mut render = renderer();
    let mut tree = iced_runtime::UserInterface::build(
        app.view(),
        Size::new(app.width, 740.),
        Default::default(),
        &mut render,
    );
    let mut labels = Labels::default();
    tree.operate(&render, &mut labels);
    labels
}

fn has(app: &App, name: &str) -> bool {
    labels(app).0.iter().any(|(s, _)| s == name)
}

fn click(app: &mut App, caption: &str) {
    let mut render = renderer();
    let size = Size::new(app.width, 740.);
    let mut tree =
        iced_runtime::UserInterface::build(app.view(), size, Default::default(), &mut render);
    let mut labels = Labels::default();
    tree.operate(&render, &mut labels);
    let position = labels
        .0
        .iter()
        .find(|(s, _)| s == caption)
        .unwrap_or_else(|| panic!("No {caption} in {:?}", labels.0))
        .1
        .center();
    assert!(
        Rectangle::with_size(size).contains(position),
        "{caption} at {position:?}"
    );
    let mut messages = vec![];
    let _ = tree.update(
        &[
            Event::Mouse(mouse::Event::CursorMoved { position }),
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
        mouse::Cursor::Available(position),
        &mut render,
        &mut clipboard::Null,
        &mut messages,
    );
    drop(tree);
    assert_eq!(messages.len(), 1, "click {caption}, position {position:?}");
    drive(app, messages.pop().unwrap());
}

fn draw(app: &App, height: u32, name: &str) {
    let mut render = renderer();
    let mut tree = iced_runtime::UserInterface::build(
        app.view(),
        Size::new(app.width, height as f32),
        Default::default(),
        &mut render,
    );
    let theme = app.theme();
    let _ = tree.update(
        &[Event::Window(iced::window::Event::RedrawRequested(
            iced::time::Instant::now(),
        ))],
        mouse::Cursor::Unavailable,
        &mut render,
        &mut clipboard::Null,
        &mut vec![],
    );
    let style = iced::advanced::renderer::Style {
        text_color: theme.palette().text,
    };
    tree.draw(&mut render, &theme, &style, mouse::Cursor::Unavailable);
    let size = Size::new(app.width as u32, height);
    let rgba = render.screenshot(size, 1., theme.palette().background);
    assert_eq!(rgba.len(), size.width as usize * size.height as usize * 4);
    assert!(rgba.chunks_exact(4).any(|p| p != &rgba[0..4]));
    if std::env::var_os("KIBO_VIEW_SCREENSHOTS").is_some() {
        fs::create_dir_all("target/extension-views").unwrap();
        image::save_buffer(
            format!("target/extension-views/{name}.png"),
            &rgba,
            size.width,
            size.height,
            image::ColorType::Rgba8,
        )
        .unwrap();
    }
}

#[test]
fn rendered_views_are_interactive_and_independent() {
    let mut app = demo();
    assert!(has(&app, "The Secret Garden"));
    draw(&app, 740, "library");
    click(&mut app, "Next page");
    assert!(has(&app, "Villette") && !has(&app, "The Secret Garden"));
    click(&mut app, "Title");
    assert!(has(&app, "Page 1 of 2"));
    click(&mut app, "Open notebook");
    assert_eq!(value(&app, "note"), "Look for descriptions of the garden.");
    click(&mut app, "Clear note");
    assert_eq!(value(&app, "note"), "");
    edit(&mut app, "note", Edit::Type("Catatan A".into()));
    draw(&app, 740, "notebook");
    click(&mut app, "Workshop");
    click(&mut app, "Check in");
    assert!(has(&app, "7"));
    click(&mut app, "Dark");
    draw(&app, 740, "workshop");
    click(&mut app, "Undo");
    assert!(has(&app, "6"));
    click(&mut app, "View agenda");
    assert_eq!(value(&app, "note"), "Bring a sample book.");
    edit(&mut app, "note", Edit::Type("Catatan B".into()));
    click(&mut app, "Reading Room");
    assert_eq!(value(&app, "note"), "Catatan A");
    click(&mut app, "Workshop");
    assert_eq!(value(&app, "note"), "Catatan B");
    click(&mut app, "Session");
    assert_eq!(value(&app, "note"), "Introduction to bookbinding");
    click(&mut app, "Extensions");
    assert!(has(&app, "Workshop Planner   ·   v1.0.0"));
    draw(&app, 740, "manager");
}

#[test]
fn responsive_split_stacks_on_small_windows() {
    let mut app = demo();
    click(&mut app, "Workshop");
    let position = |app: &App, s: &str| {
        labels(app)
            .0
            .iter()
            .find(|(name, _)| name == s)
            .unwrap()
            .1
            .center()
    };
    let a = position(&app, "Attendance");
    let b = position(&app, "Room setup");
    assert!(a.x < b.x && (a.y - b.y).abs() < 2.);
    let _ = app.update(Message::Resized(610.));
    let a = position(&app, "Attendance");
    let b = position(&app, "Room setup");
    assert!(a.y < b.y && (a.x - b.x).abs() < 50.);
    draw(&app, 940, "narrow");
    let _ = app.update(Message::Resized(430.));
    draw(&app, 650, "small");
}

#[test]
fn filters_reset_pages_and_sorting_is_scoped() {
    let mut app = demo();
    edit(&mut app, "books", Edit::Page(500));
    assert!(has(&app, "Page 2 of 2"));
    edit(&mut app, "books", Edit::Filter("FICTION".into()));
    assert!(has(&app, "3 of 8 rows"));
    assert!(has(&app, "Page 1 of 1"));
    assert!(!has(&app, "Walden"));
    click(&mut app, "Author");
    assert!(has(&app, "Author ↑"));
    click(&mut app, "Author ↑");
    assert!(has(&app, "Author ↓"));
    edit(&mut app, "books", Edit::Filter("no such author".into()));
    assert!(has(&app, "No matching rows."));
    edit(&mut app, "books", Edit::Sort(999));
    assert!(has(&app, "Author ↓"));
}

fn manifest(root: serde_json::Value) -> serde_json::Value {
    json!({
        "format":1, "api":"kibo:lab/views@1", "id":"local.custom", "name":"Custom", "version":"1.2.3",
        "permissions":[], "tab":{"id":"main","title":"Custom","views":[{"id":"main","title":"Sheet","root":root}]}
    })
}

fn write(folder: &Path, root: serde_json::Value) {
    fs::write(
        folder.join("manifest.json"),
        serde_json::to_vec(&manifest(root)).unwrap(),
    )
    .unwrap();
}

fn pick(app: &mut App, path: &Path) {
    // Trigger the native picker command but supply the chosen folder without opening a modal.
    let _ = app.update(Message::Pick);
    let ticket = app.pending.unwrap().ticket;
    drive(app, Message::Picked(ticket, Some(path.to_owned())));
}

#[test]
fn folder_pick_and_live_edit_swap_the_entire_tree_without_rebuilding() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), json!({"type":"text","value":"Original layout"}));
    let mut app = App::start(&[]);
    assert!(app.panels.is_empty());
    pick(&mut app, dir.path());
    assert!(has(&app, "Original layout"));
    let old = app.current().unwrap().route;
    write(
        dir.path(),
        json!({"type":"column","children":[
            {"type":"checkbox","id":"show","label":"Show details"},
            {"type":"when","target":"show","children":[
                {"type":"panel","title":"Extra information","children":[
                    {"type":"text","value":"Shown by a new layout"},
                    {"type":"input","id":"note","label":"Private note"},
                    {"type":"button","id":"hide","label":"Hide details","action":{"type":"toggle","target":"show"}}
                ]}
            ]}
        ]}),
    );
    drive(&mut app, Message::Tick);
    assert!(!has(&app, "Original layout") && has(&app, "Show details"));
    assert!(!has(&app, "Extra information"));
    let updated = app.current().unwrap().route;
    assert_ne!(old, updated);
    let _ = app.update(Message::Edit(old, "show".into(), Edit::Check(true)));
    assert!(!has(&app, "Extra information"));
    edit(&mut app, "note", Edit::Type("ignored while hidden".into()));
    click(&mut app, "Show details");
    assert!(has(&app, "Extra information"));
    assert_eq!(value(&app, "note"), "");
    edit(&mut app, "note", Edit::Type("kept".into()));
    click(&mut app, "Hide details");
    assert!(!has(&app, "Extra information"));
    click(&mut app, "Show details");
    assert_eq!(value(&app, "note"), "kept");
    write(
        dir.path(),
        json!({"type":"column","children":[
            {"type":"checkbox","id":"show","label":"Show details"},
            {"type":"when","target":"show","children":[
                {"type":"panel","title":"Extra information","children":[
                    {"type":"text","value":"Shown by an automatically refreshed manifest"},
                    {"type":"input","id":"note","label":"Private note"},
                    {"type":"button","id":"hide","label":"Hide details","action":{"type":"toggle","target":"show"}}
                ]}
            ]},
            {"type":"text","value":"Fresh layout"}
        ]}),
    );
    drive(&mut app, Message::Tick);
    assert!(has(&app, "Fresh layout") && value(&app, "note") == "kept");
    fs::write(dir.path().join("manifest.json"), b"{").unwrap();
    drive(&mut app, Message::Tick);
    assert!(app.error.is_some() && has(&app, "Shown by an automatically refreshed manifest"));
    assert_eq!(value(&app, "note"), "kept");
    write(
        dir.path(),
        json!({"type":"table","id":"result","columns":["Name"],"rows":[["Third layout"]]}),
    );
    click(&mut app, "Reload");
    assert!(app.error.is_none() && has(&app, "Third layout"));
    assert_eq!(app.panels.len(), 1);
    click(&mut app, "Extensions");
    click(&mut app, "Remove");
    assert!(app.panels.is_empty() && dir.path().join("manifest.json").is_file());
}

#[test]
fn stale_picker_reload_and_cross_view_events_cannot_overwrite_active_state() {
    let mut app = demo();
    let _ = app.update(Message::Pick);
    let old_ticket = app.pending.unwrap().ticket;
    let _ = app.update(Message::Picked(old_ticket, None));
    let _ = app.update(Message::Pick);
    let fresh = app.pending.unwrap().ticket;
    drive(
        &mut app,
        Message::Picked(old_ticket, Some(fixture("reading-room"))),
    );
    assert_eq!(app.pending.unwrap().ticket, fresh);
    let _ = app.update(Message::Picked(fresh, None));
    click(&mut app, "Notebook");
    let reading = app.current().unwrap().route;
    click(&mut app, "Workshop");
    click(&mut app, "Agenda");
    let _ = app.update(Message::Edit(
        reading,
        "note".into(),
        Edit::Type("foreign".into()),
    ));
    assert_eq!(value(&app, "note"), "Bring a sample book.");
    let agenda = app.current().unwrap().route;
    click(&mut app, "Session");
    let _ = app.update(Message::Edit(
        agenda,
        "note".into(),
        Edit::Type("too late".into()),
    ));
    assert_eq!(value(&app, "note"), "Introduction to bookbinding");
    let _ = app.update(Message::Reload(agenda.generation));
    let pending = app.pending.unwrap().ticket;
    let _ = app.update(Message::Remove(agenda.generation));
    let candidate = Panel::read(&fixture("workshop"), None).unwrap();
    drive(&mut app, Message::Loaded(pending, Ok(candidate)));
    assert!(app.current().is_none());
    assert_eq!(app.panels.len(), 1);
    assert!(!has(&app, "Workshop"));
}

#[test]
fn rejects_collisions_and_identity_changes_on_reload() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("manifest.json");
    let root = json!({"type":"text","value":"Initial view"});
    write(dir.path(), root.clone());
    let mut app = demo();
    pick(&mut app, dir.path());
    let active = app.current().unwrap().route;
    pick(&mut app, dir.path());
    assert!(app.error.is_some() && app.panels.len() == 3);
    for (key, value) in [
        ("/id", "local.different"),
        ("/tab/id", "different"),
        ("/tab/title", "workshop"),
    ] {
        let mut bad = manifest(root.clone());
        *bad.pointer_mut(key).unwrap() = value.into();
        fs::write(&file, serde_json::to_vec(&bad).unwrap()).unwrap();
        drive(&mut app, Message::Reload(active.generation));
        assert!(app.error.is_some());
        assert_eq!(app.current().unwrap().route, active);
        assert!(has(&app, "Initial view"));
    }
    let other = tempfile::tempdir().unwrap();
    write(other.path(), root);
    pick(&mut app, other.path());
    assert!(app.error.as_ref().unwrap().contains("ID already"));
    assert_eq!(app.current().unwrap().route, active);
}

#[test]
fn dropdown_drives_layout_and_hidden_fields_retain_their_values() {
    let mut app = demo();
    click(&mut app, "Workshop");
    click(&mut app, "Agenda");
    assert!(has(&app, "Clear reminder"));
    edit(&mut app, "mode", Edit::Select("Unknown option".into()));
    assert!(has(&app, "Clear reminder"));
    edit(&mut app, "mode", Edit::Select("Schedule".into()));
    assert!(has(&app, "Sew the spine") && !has(&app, "Clear reminder"));
    edit(&mut app, "clear", Edit::Press);
    draw(&app, 820, "schedule");
    edit(&mut app, "mode", Edit::Select("Reminder".into()));
    assert_eq!(value(&app, "note"), "Bring a sample book.");
    assert!(!has(&app, "Sew the spine"));
}

#[test]
fn true_keypress_triggers_local_markdown_preview_and_clear() {
    #[derive(Default)]
    struct Input(Option<Rectangle>);
    impl Operation for Input {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
            visit(self)
        }
        fn text_input(
            &mut self,
            _: Option<&iced::widget::Id>,
            bounds: Rectangle,
            _: &mut dyn iced::advanced::widget::operation::TextInput,
        ) {
            self.0 = Some(bounds)
        }
    }
    let mut app = demo();
    click(&mut app, "Notebook");
    click(&mut app, "Clear note");
    assert!(has(&app, "Type a note to see a preview."));
    let mut renderer = renderer();
    let mut tree = iced_runtime::UserInterface::build(
        app.view(),
        Size::new(app.width, 740.),
        Default::default(),
        &mut renderer,
    );
    let mut input = Input::default();
    tree.operate(&renderer, &mut input);
    let point = input.0.unwrap().center();
    let mut events = vec![];
    use iced::keyboard::{self, Key, key};
    let key = Key::Character("a".into());
    let _ = tree.update(
        &[
            Event::Mouse(mouse::Event::CursorMoved { position: point }),
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: key::Physical::Code(key::Code::KeyA),
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::default(),
                text: Some("a".into()),
                repeat: false,
            }),
        ],
        mouse::Cursor::Available(point),
        &mut renderer,
        &mut clipboard::Null,
        &mut events,
    );
    drop(tree);
    for event in events {
        drive(&mut app, event);
    }
    assert_eq!(value(&app, "note"), "a");
    edit(
        &mut app,
        "note",
        Edit::Type("**Next chapter** · Look for the _secret garden_.".into()),
    );
    assert!(matches!(root(&app).find("note"),Some(Node::Input{preview,..}) if !preview.is_empty()));
    draw(&app, 740, "markdown");
    edit(&mut app, "note", Edit::Type("a".repeat(257)));
    assert!(value(&app, "note").starts_with("**"));
    click(&mut app, "Clear note");
    assert!(has(&app, "Type a note to see a preview."));
}

#[test]
fn invalid_layouts_fail_before_they_can_register() {
    let bad_controls = [
        json!({"type":"unknown_widget"}),
        json!({"type":"text","value":"ok","script":"unsupported"}),
        json!({"type":"table","id":"results","columns":[],"rows":[]}),
        json!({"type":"table","id":"results","columns":["Title"],"rows":[["1","2"]]}),
        json!({"type":"select","id":"s","label":"Choice","options":["first","first"],"value":"first"}),
        json!({"type":"preview","target":"missing"}),
        json!({"type":"checkbox","id":"bad/id","label":"Choice"}),
        json!({"type":"number","id":"n","label":"Invalid","value":5,"max":0}),
        json!({"type":"button","id":"b","label":"Open","action":{"type":"open","view":"missing"}}),
        json!({"type":"column","children":[
            {"type":"input","id":"note","label":"Title"},
            {"type":"checkbox","id":"note","label":"Option"}
        ]}),
        json!({"type":"column","children":[
            {"type":"input","id":"note","label":"Title"},
            {"type":"progress","target":"note"}
        ]}),
        json!({"type":"column","children":[
            {"type":"select","id":"choice","label":"Mode","options":["A"],"value":"A"},
            {"type":"when","target":"choice","equals":"B","children":[{"type":"divider"}]}
        ]}),
        json!({"type":"markdown","value":"x".repeat(8193)}),
        json!({"type":"split","children":[{"type":"divider"}]}),
        json!({"type":"column","children":vec![json!({"type":"divider"});128]}),
    ];
    for node in bad_controls {
        let raw = serde_json::to_vec(&manifest(node.clone())).unwrap();
        assert!(
            Manifest::parse(&raw).is_err(),
            "unexpected valid layout {node}"
        );
    }
    let mut nested = json!({"type":"divider"});
    for _ in 0..8 {
        nested = json!({"type":"column","children":[nested]});
    }
    assert!(Manifest::parse(&serde_json::to_vec(&manifest(nested)).unwrap()).is_err());
    let valid = manifest(json!({"type":"text","value":"Hi"}));
    for (pointer, bad) in [
        ("/format", json!(2)),
        ("/api", json!("kibo:ui/number-panel@1")),
        ("/tab/title", json!("EXTENSIONS")),
        ("/id", json!("no-space allowed")),
        ("/id", json!("local.")),
        ("/permissions", json!(["extra"])),
        ("/version", json!("1.02.3")),
        ("/tab/views", json!([])),
    ] {
        let mut v = valid.clone();
        *v.pointer_mut(pointer).unwrap() = bad;
        assert!(
            Manifest::parse(&serde_json::to_vec(&v).unwrap()).is_err(),
            "{pointer}"
        );
    }
    let duplicate = valid
        .to_string()
        .replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
    assert!(Manifest::parse(duplicate.as_bytes()).is_err());
    assert!(Manifest::parse(&vec![0; schema::LIMIT + 1]).is_err());
}

#[test]
fn file_picker_errors_are_recoverable_and_do_not_remove_valid_tabs() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = demo();
    let route = app.current().unwrap().route;
    pick(&mut app, dir.path());
    assert!(app.error.as_ref().unwrap().contains("manifest.json"));
    fs::write(
        dir.path().join("manifest.json"),
        vec![b' '; schema::LIMIT + 1],
    )
    .unwrap();
    pick(&mut app, dir.path());
    assert!(app.error.as_ref().unwrap().contains("128 KiB"));
    assert_eq!(app.current().unwrap().route, route);
    assert_eq!(app.panels.len(), 2);
    write(dir.path(), json!({"type":"text","value":"Valid now"}));
    pick(&mut app, dir.path());
    assert!(app.error.is_none() && has(&app, "Valid now"));
}

#[test]
fn manifest_rejects_nested_duplicates_bad_controls_and_size_overruns() {
    let base = manifest(json!({"type":"column","children":[
        {"type":"text","value":"ok"},
        {"type":"input","id":"note","label":"Note"}
    ]}));
    let text = serde_json::to_string(&base).unwrap();
    for duplicate in [
        text.replacen("\"format\":1", "\"format\":1,\"format\":1", 1),
        text.replacen(
            "\"type\":\"column\"",
            "\"type\":\"column\",\"type\":\"column\"",
            1,
        ),
        text.replacen("\"id\":\"note\"", "\"id\":\"note\",\"id\":\"note\"", 1),
        format!("{text} {{}}"),
    ] {
        assert!(
            Manifest::parse(duplicate.as_bytes()).is_err(),
            "unexpected valid JSON {duplicate}"
        );
    }
    for bad in [
        "line\nbreak",
        "tab\tvalue",
        "right\u{202e}to-left",
        "separator\u{2028}here",
    ] {
        let doc = manifest(json!({"type":"text","value":bad}));
        assert!(
            Manifest::parse(&serde_json::to_vec(&doc).unwrap()).is_err(),
            "control text accepted: {bad:?}"
        );
    }
    let mut padded = manifest(json!({"type":"text","value":"ok"}));
    padded["tab"]["title"] = json!(" Custom");
    assert!(Manifest::parse(&serde_json::to_vec(&padded).unwrap()).is_err());

    let empty = manifest(json!({"type":"table","id":"t","columns":["A"],"rows":[]}));
    assert!(Manifest::parse(&serde_json::to_vec(&empty).unwrap()).is_ok());
    let rows = |count: usize| -> Vec<Vec<String>> {
        (1..=count)
            .map(|i| vec![format!("Row {i}")])
            .collect()
    };
    for count in [500, 501] {
        let doc = manifest(json!({
            "type":"table", "id":"t", "columns":["A"], "rows": rows(count)
        }));
        let parsed = Manifest::parse(&serde_json::to_vec(&doc).unwrap());
        assert_eq!(parsed.is_ok(), count == 500, "{count} rows");
    }
    let columns: Vec<String> = (0..9).map(|i| format!("Column {i}")).collect();
    let wide = serde_json::json!({
        "type":"table", "id":"t", "columns": columns, "rows":[columns.iter().map(|_| "x").collect::<Vec<_>>()]
    });
    let doc = manifest(wide);
    assert!(Manifest::parse(&serde_json::to_vec(&doc).unwrap()).is_err());
    let mut long_markdown = manifest(json!({"type":"text","value":"ok"}));
    long_markdown["tab"]["views"][0]["root"] =
        json!({"type":"markdown","value": (0..129).map(|i| format!("line {i}")).collect::<Vec<_>>().join("\n")});
    assert!(Manifest::parse(&serde_json::to_vec(&long_markdown).unwrap()).is_err());
}

#[test]
fn empty_and_large_tables_paginate_filter_and_survive_narrow_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let rows: Vec<_> = (1..=23)
        .map(|i| json!([format!("Item {i}"), "B", "C", "D", "E", "F", "G", "H"]))
        .collect();
    write(
        dir.path(),
        json!({"type":"column","children":[
            {"type":"table","id":"empty","columns":["Name","Status"],"rows":[]},
            {"type":"table","id":"full","columns":["A","B","C","D","E","F","G","H"],"rows":rows}
        ]}),
    );
    let mut app = App::start(&[]);
    pick(&mut app, dir.path());
    assert!(has(&app, "0 of 0 rows"));
    assert!(has(&app, "23 of 23 rows"));
    assert!(has(&app, "Page 1 of 5"));
    assert!(has(&app, "No matching rows."));
    edit(&mut app, "full", Edit::Page(99));
    assert!(has(&app, "Page 5 of 5"));
    assert!(has(&app, "Item 23") && !has(&app, "Item 1"));
    edit(&mut app, "full", Edit::Filter("item 23".into()));
    assert!(has(&app, "1 of 23 rows") && has(&app, "Page 1 of 1"));
    edit(&mut app, "full", Edit::Filter("missing".into()));
    assert!(has(&app, "0 of 23 rows") && has(&app, "No matching rows."));
    let _ = app.update(Message::Resized(850.));
    draw(&app, 800, "tables-850");
    let _ = app.update(Message::Resized(430.));
    draw(&app, 700, "tables-430");
}

#[test]
fn conditional_nodes_inside_rows_and_splits_take_no_space() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        json!({"type":"column","children":[
            {"type":"checkbox","id":"show","label":"Show details"},
            {"type":"row","children":[
                {"type":"text","value":"Row start"},
                {"type":"when","target":"show","children":[
                    {"type":"text","value":"Row detail"}
                ]}
            ]},
            {"type":"split","children":[
                {"type":"panel","title":"Left","children":[
                    {"type":"text","value":"Always"}
                ]},
                {"type":"when","target":"show","children":[
                    {"type":"panel","title":"Right","children":[
                        {"type":"text","value":"Conditional"}
                    ]}
                ]}
            ]}
        ]}),
    );
    let mut app = App::start(&[]);
    pick(&mut app, dir.path());
    assert!(has(&app, "Always"));
    assert!(!has(&app, "Row detail") && !has(&app, "Conditional"));
    click(&mut app, "Show details");
    assert!(has(&app, "Row detail") && has(&app, "Conditional"));
    let position = |app: &App, s: &str| {
        labels(app)
            .0
            .iter()
            .find(|(name, _)| name == s)
            .unwrap()
            .1
            .center()
    };
    let left = position(&app, "Always");
    let right = position(&app, "Conditional");
    assert!(left.x < right.x && (left.y - right.y).abs() < 2.);
    let _ = app.update(Message::Resized(600.));
    let left = position(&app, "Always");
    let right = position(&app, "Conditional");
    assert!(left.y < right.y);
    click(&mut app, "Show details");
    assert!(!has(&app, "Row detail") && !has(&app, "Conditional"));
}

#[test]
fn actions_cannot_mutate_controls_hidden_by_a_condition() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        json!({"type":"column","children":[
            {"type":"checkbox","id":"gate","label":"Gate"},
            {"type":"button","id":"arm","label":"Arm hidden checkbox","action":{"type":"toggle","target":"inside"}},
            {"type":"button","id":"wipe","label":"Wipe hidden input","action":{"type":"clear","target":"text"}},
            {"type":"button","id":"bump","label":"Bump hidden number","action":{"type":"adjust","target":"count","by":1}},
            {"type":"when","target":"gate","children":[
                {"type":"checkbox","id":"inside","label":"Inside checkbox"},
                {"type":"input","id":"text","label":"Inside input","value":"keep"},
                {"type":"number","id":"count","label":"Inside number","value":5,"max":10}
            ]}
        ]}),
    );
    let mut app = App::start(&[]);
    pick(&mut app, dir.path());
    assert!(!has(&app, "Inside checkbox"));
    edit(&mut app, "arm", Edit::Press);
    edit(&mut app, "wipe", Edit::Press);
    edit(&mut app, "bump", Edit::Press);
    click(&mut app, "Gate");
    assert!(has(&app, "Inside checkbox"));
    assert_eq!(value(&app, "text"), "keep");
    assert!(matches!(
        root(&app).find("inside"),
        Some(Node::Checkbox { checked: false, .. })
    ));
    assert!(matches!(
        root(&app).find("count"),
        Some(Node::Number { value: 5, .. })
    ));
    edit(&mut app, "gate", Edit::Check(false));
    edit(&mut app, "text", Edit::Type("hidden edit".into()));
    assert_eq!(value(&app, "text"), "keep");
}

#[test]
fn startup_reports_bad_folders_and_enforces_folder_limit() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let app = App::start(&[missing, fixture("workshop")]);
    assert_eq!(app.panels.len(), 1);
    let error = app.error.as_ref().expect("startup error");
    assert!(error.contains("missing"), "{error}");
    assert!(has(&app, "Studio workshop"));

    let mut folders = Vec::new();
    for i in 0..9 {
        let folder = dir.path().join(format!("ext-{i}"));
        fs::create_dir(&folder).unwrap();
        let mut m = manifest(json!({"type":"text","value":format!("Extension {i}")}));
        m["id"] = json!(format!("local.ext{i}"));
        m["tab"]["id"] = json!(format!("tab{i}"));
        m["tab"]["title"] = json!(format!("Ext {i}"));
        fs::write(folder.join("manifest.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        folders.push(folder);
    }
    let app = App::start(&folders);
    assert_eq!(app.panels.len(), MAX_PANELS);
    assert!(app.error.as_ref().unwrap().contains("first 8"));
    let mut app = App::start(&folders[..MAX_PANELS]);
    assert!(app.error.is_none());
    assert_eq!(app.panels.len(), MAX_PANELS);
    let active = app.current().unwrap().route;
    pick(&mut app, &folders[MAX_PANELS]);
    assert!(app.error.as_ref().unwrap().contains("Limit"));
    assert_eq!(app.panels.len(), MAX_PANELS);
    assert_eq!(app.current().unwrap().route, active);
}
