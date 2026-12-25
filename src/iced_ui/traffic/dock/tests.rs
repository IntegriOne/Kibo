use super::*;
use iced::{Point, Size, mouse};
use iced_runtime::{
    UserInterface,
    core::{clipboard, renderer},
    user_interface::Cache,
};
use kibo::{Project, audit::HeaderAudit};
use tempfile::tempdir;

trait SoftwareLayers {
    fn layers(&mut self) -> &[iced_tiny_skia::Layer];
}

impl SoftwareLayers for iced::Renderer {
    fn layers(&mut self) -> &[iced_tiny_skia::Layer] {
        let Self::Secondary(renderer) = self else {
            panic!("expected software test renderer")
        };
        renderer.layers()
    }
}

#[test]
fn intruder_dock_moves_drags_collapses_and_reopens_without_losing_request() {
    use crate::tools::{
        Event::Review,
        intruder::{Event as I, Panel as Side},
    };
    use mouse::Button::{Left, Right};
    let mut app = workspace();
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let _ = app.update(M::Tool(Review(I::TargetUrl(
        "http://example.invalid".into(),
    ))));
    app.tools
        .workspace
        .tab_mut()
        .positions
        .set_marked_text("GET /note HTTP/1.1\r\n\r\n");
    app.tools.workspace.editor = text_editor::Content::with_text("GET /note HTTP/1.1\r\n\r\n");
    app.dirty = false;
    let mut ui = Surface::new();
    let drag = |ui: &mut Surface, app: &mut App, x: f32, to: f32| {
        let start = Point::new(x, 350.);
        let end = Point::new(to, 350.);
        ui.pointer(app, start, &[mouse::Event::ButtonPressed(Left)]);
        ui.pointer(app, end, &[mouse::Event::CursorMoved { position: end }]);
        ui.pointer(app, end, &[mouse::Event::ButtonReleased(Left)]);
    };
    let panel = Some(Side::Payloads);
    drag(&mut ui, &mut app, 785., 755.);
    assert_eq!(
        app.tools.workspace.panel_layout(),
        (false, panel, Some(485.))
    );
    ui.click(&mut app, 755., 350., Right);
    assert_eq!(app.tools.workspace.panel_layout(), (false, panel, None));
    ui.click(&mut app, 1168., 141., Left);
    assert_eq!(app.tools.workspace.panel_layout(), (true, panel, None));
    drag(&mut ui, &mut app, 494., 524.);
    assert_eq!(
        app.tools.workspace.panel_layout(),
        (true, panel, Some(485.))
    );
    ui.click(&mut app, 499., 141., Left);
    assert_eq!(app.tools.workspace.panel_layout(), (true, None, Some(485.)));
    ui.click(&mut app, 18., 306., Left);
    ui.click(&mut app, 18., 306., Left);
    assert_eq!(
        app.tools.workspace.panel_layout(),
        (true, Some(Side::Resources), Some(485.))
    );
    ui.click(&mut app, 473., 141., Left);
    assert_eq!(
        app.tools.workspace.panel_layout(),
        (false, Some(Side::Resources), Some(485.))
    );
    assert_eq!(
        app.tools.workspace.editor.text(),
        "GET /note HTTP/1.1\r\n\r\n"
    );
    assert!(!app.dirty);
}
#[test]
fn draft_numbers_follow_wrapping_formatting_scroll_and_preferences() {
    use iced::advanced::{graphics::text::Text, text::Alignment};
    use mouse::{Event::WheelScrolled, ScrollDelta::Pixels};
    let numbers = |ui: &mut Surface| {
        ui.renderer
            .layers()
            .iter()
            .flat_map(|layer| &layer.text)
            .flat_map(|item| item.as_slice())
            .filter_map(|text| match text {
                Text::Cached {
                    content,
                    bounds,
                    align_x: Alignment::Right,
                    ..
                } if bounds.x < 55. => content.parse::<usize>().ok(),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut app = workspace();
    app.settings.store.current.wrap = true;
    let mut ui = Surface::new();
    app.create_draft(String::new(), None);
    ui.input(&mut app, Point::ORIGIN, &[]);
    assert_eq!(numbers(&mut ui), [1]);
    let raw = format!(
        "POST /notes HTTP/1.1\r\nX-Notes: {}\r\n\r\n{{\"title\":\"local\"}}",
        "word ".repeat(60)
    );
    app.create_draft(raw.clone(), None);
    ui.input(&mut app, Point::ORIGIN, &[]);
    let wrapped = ui
        .renderer
        .layers()
        .iter()
        .flat_map(|layer| &layer.text)
        .flat_map(|item| item.as_slice())
        .any(|text| {
            let Text::Editor { editor, .. } = text else {
                return false;
            };
            editor.upgrade().is_some_and(|editor| {
                editor
                    .buffer()
                    .layout_runs()
                    .filter(|run| run.line_i == 1)
                    .count()
                    > 1
            })
        });
    assert!(
        wrapped,
        "the long request header wraps into multiple visual rows"
    );
    assert_eq!(numbers(&mut ui), [1, 2, 3, 4]);
    assert_eq!(app.project.drafts[1], raw);
    let long = (1..=600)
        .map(|i| format!("line {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    app.create_draft(long, None);
    ui.input(&mut app, Point::ORIGIN, &[]);
    ui.pointer(
        &mut app,
        Point::new(85., 350.),
        &[WheelScrolled {
            delta: Pixels { x: 0., y: -1200. },
        }],
    );
    ui.input(&mut app, Point::ORIGIN, &[]);
    // A partial first or last row must be clipped by the editor layer
    // before it can overlap the tabs or the search bar.
    assert!(ui.renderer.layers().iter().any(|layer| {
        layer.text.iter().flat_map(|item| item.as_slice()).any(|text| {
            matches!(text, Text::Editor {position, ..} if position.x < 80. && position.y < layer.bounds.y)
        })
    }));
    let rows = numbers(&mut ui);
    assert!(
        rows.len() > 3 && rows[0] > 1 && rows.windows(2).all(|w| w[0] + 1 == w[1]),
        "{rows:?}"
    );
    app.settings.store.current.line_numbers = false;
    ui.input(&mut app, Point::ORIGIN, &[]);
    assert!(numbers(&mut ui).is_empty());
}

#[test]
fn search_marks_remain_visible_when_the_draft_editor_is_unfocused() {
    use crate::message_view::{ACTIVE, Action, MATCH, Mode};
    let mut app = workspace();
    app.settings.store.current.line_numbers = false;
    let raw = "Été\r\n猫 xyz\r\né xyz";
    app.create_draft(raw.into(), None);
    app.dirty = false;
    let mut ui = Surface::new();
    let marks = |ui: &mut Surface, color: iced::Color| {
        ui.renderer.layers().iter().flat_map(|layer| &layer.quads)
            .filter(|(_, bg)| matches!(bg, iced::Background::Color(c) if c.r==color.r && c.g==color.g && c.b==color.b && c.a<1.))
            .count()
    };
    let _ = app.update(M::Pane(false, Action::Mode(Mode::Raw)));
    let _ = app.update(M::Pane(false, Action::Find("xyz".into())));
    ui.input(&mut app, Point::ORIGIN, &[]);
    assert!(marks(&mut ui, MATCH) > 0);
    let _ = app.update(M::Pane(false, Action::Next(false)));
    ui.input(&mut app, Point::ORIGIN, &[]);
    assert_eq!(app.editors[0].selection().as_deref(), Some("xyz"));
    assert_eq!(app.editors[0].cursor().position.line, 2);
    assert!(marks(&mut ui, MATCH) > 0 && marks(&mut ui, ACTIVE) > 0);
    let _ = app.update(M::Pane(false, Action::Find(String::new())));
    ui.input(&mut app, Point::ORIGIN, &[]);
    assert_eq!(marks(&mut ui, MATCH) + marks(&mut ui, ACTIVE), 0);
    assert_eq!(app.project.drafts[0], raw);
    assert!(!app.dirty);
}

#[test]
fn intruder_context_menu_reads_the_current_sheet_without_overwriting_the_draft() {
    use crate::edit_menu::{Command, Menu};
    let mut app = workspace();
    app.create_draft("Local notes".into(), None);
    let raw = r#"{"label":"Café"}"#;
    let _ = app.update(M::Go(Tab::Intruder, 0));
    app.tools.workspace.tab_mut().positions.set_marked_text(raw);
    app.tools.workspace.editor = text_editor::Content::with_text(raw);
    let mut ui = Surface::new();
    ui.click(&mut app, 160., 358., mouse::Button::Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Review)));
    assert_eq!(app.menu_text(Menu::Review, true).as_deref(), Some(raw));
    let _ = app.update(M::EditMenu(Command::SelectAll));
    assert_eq!(app.menu_text(Menu::Review, false).as_deref(), Some(raw));
    assert!(
        matches!(app.shortcut(crate::shortcuts::tests::press("c", iced::keyboard::Modifiers::ALT)), M::Copy(ref text) if text == "{\n  \"label\":\"Café\"\n}")
    );
    let _ = app.update(app.named_shortcut("Send to Decoder"));
    assert_eq!(app.tab, Tab::Decoder);
    assert!(app.project.decoder_hex);
    assert_eq!(
        app.project.decoder_input,
        kibo::decoder::transforms::spaced_hex(raw.as_bytes())
    );
    assert_eq!(app.project.drafts, ["Local notes"]);
}

#[test]
fn intruder_markers_copy_config_and_send_flows_work_end_to_end() {
    use crate::{
        settings::{Change, Event as SE, NewTab},
        tools::{Event::Review, intruder::Event as I},
        traffic::Event as TE,
    };
    let mut app = workspace();
    app.project.entries[0].request =
        "POST /login?u=alice HTTP/1.1\r\nHost: demo.test\r\n\r\np=secret".into();
    // Send from recorded entry to Intruder opens a new tab with auto-placed markers.
    let _ = app.update(M::Traffic(TE::ToIntruder(0)));
    assert_eq!(app.tab, Tab::Intruder);
    assert_eq!(app.tools.workspace.tab().positions.position_count(), 2);
    assert!(
        app.tools
            .workspace
            .tab()
            .positions
            .text
            .contains("u=§alice§")
    );
    assert!(
        app.tools
            .workspace
            .tab()
            .positions
            .text
            .contains("p=§secret§")
    );

    // Clear and re-mark with append placement.
    let _ = app.update(M::Settings(SE::Change(Change::IntruderAutoPlace(true))));
    let _ = app.update(M::Tool(Review(I::ClearMarks)));
    assert_eq!(app.tools.workspace.tab().positions.position_count(), 0);
    let _ = app.update(M::Tool(Review(I::AutoMark)));
    assert!(
        app.tools
            .workspace
            .tab()
            .positions
            .text
            .contains("u=alice§§")
    );
    assert!(
        app.tools
            .workspace
            .tab()
            .positions
            .text
            .contains("p=secret§§")
    );

    // Copy config to a new tab copies payloads/settings/attack type but preserves default request.
    let _ = app.update(M::Tool(Review(I::AttackType(
        kibo::intruder::AttackType::ClusterBomb,
    ))));
    let _ = app.update(M::Settings(SE::Change(Change::IntruderNewTab(
        NewTab::LastTab,
    ))));
    let before = app.tools.workspace.sheets.len();
    let _ = app.update(M::Tool(Review(I::New)));
    assert_eq!(app.tools.workspace.sheets.len(), before + 1);
    assert_eq!(
        app.tools.workspace.tab().positions.attack_type,
        kibo::intruder::AttackType::ClusterBomb
    );
    assert!(!app.tools.workspace.tab().positions.text.contains("/login"));

    // Send Intruder request to Repeater strips markers.
    let _ = app.update(M::IntruderToRepeater);
    assert_eq!(app.tab, Tab::Repeater);
    assert!(!app.project.drafts[app.draft].contains('§'));

    // The line ends arrive as CRLF even when the marked request held bare LF
    // (`IntruderTool:450` rewrites them before the draft is created).
    app.tools
        .workspace
        .tab_mut()
        .positions
        .set_marked_text("GET /a HTTP/1.0\nHost: demo.test\n\nx=1");
    let _ = app.update(M::IntruderToRepeater);
    let draft = &app.project.drafts[app.draft];
    assert!(draft.contains("\r\n"));
    assert_eq!(draft.matches('\n').count(), draft.matches("\r\n").count());
}

#[test]
fn intruder_double_click_renames_one_tab_before_focus_moves_to_another() {
    use crate::tools::{Event::Review, intruder::Event as R};
    use iced::keyboard::key::Named;
    use mouse::Button::{Left, Right};
    let mut app = App::default();
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let mut ui = Surface::new();
    assert!(app.showing_tool_intro());
    let close = app.width - 21.;
    ui.click(&mut app, close, 91., Left);
    assert!(!app.showing_tool_intro());
    ui.click(&mut app, 74., 93., Left);
    ui.click(&mut app, 20., 93., Right);
    assert_eq!(app.popup, Some(Popup::ReviewMenu(0)));
    let active = |app: &App| match app.tools.workspace.tab_action("Rename tab") {
        Some(M::Tool(Review(R::Rename(index)))) => index,
        _ => panic!("Rename tab unavailable"),
    };
    assert_eq!(active(&app), 0);
    ui.named_key(&mut app, Named::Escape);
    ui.click(&mut app, 68., 93., Left);
    ui.click(&mut app, 68., 93., Left);
    assert_eq!(app.popup, Some(Popup::ReviewName));
    ui.click(&mut app, 68., 93., Left);
    let _ = app.update(M::Tool(Review(R::Name(" Review ✓ ".into()))));
    ui.click(&mut app, 20., 93., Left);
    assert_eq!(app.popup, None);
    assert_eq!(active(&app), 0);
    for event in [R::TabSearch, R::Name("review ✓".into()), R::FindTab] {
        let _ = app.update(M::Tool(Review(event)));
    }
    assert_eq!(active(&app), 1);
}
#[test]
fn intro_links_open_the_correct_tool_and_do_not_mutate_other_preferences() {
    use mouse::Button::Left;
    let mut app = App::default();
    let mut ui = Surface::new();
    let _ = app.update(M::Go(Tab::Intruder, 0));
    ui.click(&mut app, 961., 738., Left);
    assert!(!app.showing_tool_intro());
    assert!(app.settings.store.current.hide_intruder_intro);
    assert!(!app.settings.store.current.hide_repeater_intro);
    assert!(!app.dirty);
    let _ = app.update(M::Go(Tab::Repeater, 0));
    assert!(app.showing_tool_intro());
    ui.click(&mut app, 904., 510., Left);
    assert_eq!(app.project.drafts, [""]);
    assert!(!app.showing_tool_intro());
    assert_eq!(app.tab, Tab::Repeater);
}

#[test]
fn narrow_header_keeps_the_tab_strip_on_one_line() {
    use mouse::Button::{Left, Right};
    let mut app = App {
        width: 850.,
        height: 560.,
        ..App::default()
    };
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let mut ui = Surface::new();
    assert!(app.showing_tool_intro());
    let close = app.width - 21.;
    ui.click(&mut app, close, 91., Left);
    assert!(!app.showing_tool_intro());
    ui.click(&mut app, 74., 93., Left);
    ui.click(&mut app, 71., 93., Right);
    assert_eq!(app.popup, Some(Popup::ReviewMenu(1)));
}

#[test]
fn archive_controls_work_through_the_widget_tree_and_cancel_preserves_rows() {
    use crate::tools::archive::{Dialog, Event};
    use iced::keyboard::key::Named;
    use kibo::intruder::{Results, Row};
    use mouse::Button::{Left, Right};
    let mut app = App::default();
    app.tools.archive.load(Results {
        rows: (0..104)
            .map(|i| Row {
                number: i,
                status: Some(204),
                first_byte_ms: None,
                completed_ms: None,
                error: false,
                timed_out: false,
                length: None,
            })
            .collect(),
    });
    app.tools.workspace.results = true;
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let mut ui = Surface::new();
    ui.click(&mut app, 102., 141., Left);
    assert_eq!(app.popup, Some(Popup::Archive(Dialog::Filter)));
    ui.click(&mut app, 397., 507., Left);
    ui.click(&mut app, 960., 510., Left);
    assert!(app.popup.is_none());
    ui.named_key(&mut app, Named::ArrowDown);
    ui.named_key(&mut app, Named::Enter);
    assert!(app.popup.is_none());
    ui.click(&mut app, 1167., 140., Left);
    ui.named_key(&mut app, Named::End);
    assert!(matches!(
        app.shortcut(crate::shortcuts::tests::press(
            "c",
            iced::keyboard::Modifiers::empty()
        )),
        M::Archive(Event::Copy)
    ));
    ui.named_key(&mut app, Named::Enter);
    assert_eq!(app.popup, Some(Popup::Archive(Dialog::Note)));
    ui.named_key(&mut app, Named::Escape);
    ui.click(&mut app, 160., 176., Right);
    assert_eq!(app.popup, Some(Popup::Archive(Dialog::Columns)));
    ui.named_key(&mut app, Named::Escape);
    ui.click(&mut app, 1205., 103., Left);
    assert_eq!(app.popup, Some(Popup::Archive(Dialog::Clear)));
    ui.named_key(&mut app, Named::Escape);
    assert_eq!(app.tools.archive.len(), 104);
    assert!(!app.dirty);
}

#[test]
fn intruder_widget_tabs_archive_and_inline_rename_are_reachable() {
    use mouse::Button::{Left, Right};
    let mut app = workspace();
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let mut ui = Surface::new();
    ui.click(&mut app, 74., 93., Left);
    ui.click(&mut app, 71., 93., Right);
    assert_eq!(app.popup, Some(Popup::ReviewMenu(1)));
    ui.click(&mut app, 119., 109., Left);
    assert_eq!(app.popup, Some(Popup::ReviewName));
    ui.click(&mut app, 71., 93., Left);
    assert_eq!(app.popup, Some(Popup::ReviewName));
    ui.named_key(&mut app, iced::keyboard::key::Named::Escape);
    assert!(app.popup.is_none());
    ui.click(&mut app, 1236., 93., Left);
    assert_eq!(app.popup, Some(Popup::ReviewSearch));
    ui.named_key(&mut app, iced::keyboard::key::Named::Escape);
    assert!(app.popup.is_none());
    ui.click(&mut app, 1192., 93., Left);
    assert!(app.tools.workspace.results);
    ui.click(&mut app, 64., 104., Left);
    assert!(!app.tools.workspace.results);
}

#[test]
fn unsourced_draft_can_switch_views_and_layouts_from_the_editor() {
    use crate::message_view::{Layout, Mode};
    use mouse::Button::Left;
    let mut app = App::default();
    app.create_draft("local".into(), None);
    app.dirty = false;
    let mut ui = Surface::new();
    ui.click(&mut app, 97., 227., Left);
    assert_eq!(app.drafts.pane.options.mode, Mode::Raw);
    ui.click(&mut app, 157., 227., Left);
    assert_eq!(app.drafts.pane.options.mode, Mode::Hex);
    ui.click(&mut app, 32., 227., Left);
    assert_eq!(app.drafts.pane.options.mode, Mode::Pretty);
    ui.click(&mut app, 958., 190., Left);
    assert_eq!(app.traffic.layout, Layout::Single(false));
    ui.click(&mut app, 115., 190., Left);
    assert_eq!(app.traffic.layout, Layout::Single(true));
    ui.click(&mut app, 44., 190., Left);
    assert_eq!(app.traffic.layout, Layout::Single(false));
    ui.click(&mut app, 931., 190., Left);
    assert_eq!(app.traffic.layout, Layout::Stacked);
    assert!(!app.dirty);
}

#[test]
fn repeater_tab_search_moves_with_arrow_keys() {
    use crate::drafts::{Command as C, Dialog, Event};
    use iced::keyboard::key::Named;
    let mut app = App::default();
    for text in ["one", "two", "three"] {
        app.create_draft(text.into(), None);
    }
    let _ = app.update(M::DraftAction(Event::Strip(C::Show(Dialog::Search))));
    let mut ui = Surface::new();
    ui.named_key(&mut app, Named::ArrowDown);
    ui.named_key(&mut app, Named::ArrowDown);
    ui.named_key(&mut app, Named::ArrowUp);
    let _ = app.update(M::DraftAction(Event::Strip(C::Search)));
    assert_eq!(app.draft, 1);
    assert_eq!(app.editors[0].text(), "two");
}

#[test]
fn restore_project_menu_previews_changes_before_applying_and_escape_cancels() {
    use crate::settings::{Event, ProjectAction};
    use mouse::Button::Left;
    let mut app = App::default();
    app.project
        .scope
        .add("https://example.invalid/", false, false)
        .unwrap();
    app.project.match_rules.http.clear();
    let mut ui = Surface::new();
    for cancel in [true, false] {
        ui.click(&mut app, 150., 17., Left);
        ui.hover(&mut app, 171., 54.);
        ui.click(&mut app, 430., 136., Left);
        assert!(app.settings.project_settings_open(app.main_window));
        assert!(!app.dirty);
        assert!(!app.project.scope.is_empty());
        let _ = app.update(M::Settings(Event::ProjectSettings(ProjectAction::Select(
            0, true,
        ))));
        let _ = app.update(M::Settings(Event::ProjectSettings(ProjectAction::Select(
            1, false,
        ))));
        if cancel {
            ui.named_key(&mut app, iced::keyboard::key::Named::Escape);
            assert!(!app.settings.project_settings_open(app.main_window));
            assert!(!app.dirty);
        } else {
            let _ = app.update(M::Settings(Event::ProjectSettings(ProjectAction::Apply)));
        }
    }
    assert!(!app.settings.project_settings_open(app.main_window));
    assert!(app.project.scope.is_empty());
    assert!(app.project.match_rules.http.is_empty());
    assert!(app.dirty);
}

#[test]
fn project_and_user_menus_route_to_existing_settings_actions() {
    use mouse::Button::Left;
    let mut app = App::default();
    app.settings.store.current.zoom = 150;
    app.create_draft("retained".into(), None);
    let mut ui = Surface::new();
    ui.click(&mut app, 58., 17., Left);
    ui.hover(&mut app, 130., 137.);
    ui.click(&mut app, 327., 137., Left);
    assert!(app.popup.is_none());
    assert_eq!(app.settings.store.current.zoom, 100);
    assert_eq!(app.project.drafts, ["retained"]);
    ui.click(&mut app, 150., 17., Left);
    ui.hover(&mut app, 169., 55.);
    ui.click(&mut app, 443., 55., Left);
    assert!(app.popup.is_none());
    assert!(app.settings.id.is_some());
    assert_eq!(app.project.drafts, ["retained"]);
}

// Send the pointer through the actual Iced widget tree. This exercises hit
// testing, overlays and layout before the app processes the emitted messages.
struct Surface {
    renderer: iced::Renderer,
    cache: Cache,
}
impl Surface {
    fn new() -> Self {
        Self {
            renderer: crate::tests::renderer(FACE, iced::Pixels(16.)),
            cache: Cache::new(),
        }
    }
    fn pointer(&mut self, app: &mut App, point: Point, events: &[mouse::Event]) {
        let events: Vec<_> = events.iter().cloned().map(iced::Event::Mouse).collect();
        self.input(app, point, &events);
    }
    fn ctrl(&mut self, app: &mut App, k: &str) {
        let key = crate::shortcuts::tests::press(k, iced::keyboard::Modifiers::empty());
        self.input(app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    }
    fn input(&mut self, app: &mut App, point: Point, events: &[iced::Event]) {
        let size = Size::new(app.width / app.zoom, app.height / app.zoom);
        let mut tree = UserInterface::build(
            app.window_view(app.main_window),
            size,
            std::mem::take(&mut self.cache),
            &mut self.renderer,
        );
        let mut messages = Vec::new();
        let cursor = mouse::Cursor::Available(point);
        let _ = tree.update(
            events,
            cursor,
            &mut self.renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        tree.draw(
            &mut self.renderer,
            &app.settings.store.current.theme(),
            &renderer::Style::default(),
            cursor,
        );
        self.cache = tree.into_cache();
        for msg in messages {
            let _ = app.update(msg);
        }
    }
    fn click(&mut self, app: &mut App, x: f32, y: f32, button: mouse::Button) {
        self.clicks(app, x, y, button, 1);
    }
    fn clicks(&mut self, app: &mut App, x: f32, y: f32, button: mouse::Button, count: usize) {
        let point = Point::new(x, y);
        let mut events = Vec::with_capacity(1 + count * 2);
        events.push(mouse::Event::CursorMoved { position: point });
        for _ in 0..count {
            events.push(mouse::Event::ButtonPressed(button));
            events.push(mouse::Event::ButtonReleased(button));
        }
        self.pointer(app, point, &events);
    }
}
#[test]
fn proxy_intercept_preview_uses_edited_text_and_preserves_the_capture() {
    use crate::edit_menu::Menu;
    use crate::message_view::{Action as PaneAction, Mode};
    use crate::traffic::{Event, intercept::Action as I};
    use iced::widget::text_editor::{Action, Edit};
    let mut app = workspace();
    let mut ui = Surface::new();
    let original = app.project.entries[0].request.clone();
    let review = |action| M::Traffic(Event::Intercept(action));
    let _ = app.update(review(I::LoadHistory));
    let request = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\ncafé";
    let reply = "HTTP/1.1 202 Accepted\r\n\r\nnoted";
    for (response, text) in [(false, request), (true, reply)] {
        if response {
            let _ = app.update(review(I::ShowResponse));
        }
        let _ = app.update(review(I::Edit));
        let _ = app.update(review(I::Input(0, response, Action::SelectAll)));
        let paste = Action::Edit(Edit::Paste(text.to_owned().into()));
        let _ = app.update(review(I::Input(0, response, paste)));
        let _ = app.update(review(I::Preview(0, response)));
        let _ = app.update(review(I::Input(
            0,
            response,
            Action::Edit(Edit::Insert('!')),
        )));
        for mode in [Mode::Pretty, Mode::Hex, Mode::Raw] {
            let _ = app.update(M::Pane(response, PaneAction::Mode(mode)));
            drop(app.intercept_view());
            assert_eq!(
                app.menu_text(Menu::Saved(response), true).as_deref(),
                Some(text)
            );
        }
        let _ = app.update(M::Pane(response, PaneAction::Select(0..4)));
        assert_eq!(
            app.menu_text(Menu::Saved(response), false).as_deref(),
            Some(&text[..4])
        );
    }
    let _ = app.update(review(I::ShowRequest));
    let _ = app.update(review(I::Edit));
    assert_eq!(
        app.traffic.intercept.editor(0, false).unwrap().text(),
        request
    );
    let _ = app.update(review(I::Preview(0, false)));
    ui.ctrl(&mut app, "r");
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts[app.draft], request);
    assert_eq!(app.project.entries[0].request, original);
    app.go(Tab::Proxy, 0);
    let _ = app.update(review(I::Revert));
    let _ = app.update(M::Pane(false, PaneAction::Select(0..3)));
    assert_eq!(
        app.menu_text(Menu::Saved(false), false).as_deref(),
        Some("GET")
    );
    assert_eq!(app.traffic.intercept.draft(0, true), Some(reply));
}

#[test]
fn proxy_intercept_focused_editor_undo_redo_and_delete_line_follow_the_selected_row() {
    use crate::traffic::{Event, intercept::Action as I};
    use iced::widget::text_editor::{Action, Edit};
    let mut app = workspace();
    let mut ui = Surface::new();
    app.go(Tab::Proxy, 0);
    let send = |app: &mut App, action| {
        let _ = app.update(M::Traffic(Event::Intercept(action)));
    };
    send(&mut app, I::LoadHistory);
    send(&mut app, I::Edit);
    ui.click(&mut app, 225., 589., mouse::Button::Left);
    let original = app.project.entries[0].request.clone();
    let stale_drop = app.named_shortcut("Drop intercepted message");
    let raw = "GET /demo HTTP/1.1\r\nHost: docs.invalid\r\n\r\ncafé";
    send(&mut app, I::Input(0, false, Action::SelectAll));
    send(
        &mut app,
        I::Input(0, false, Action::Edit(Edit::Paste(raw.to_owned().into()))),
    );
    let _ = app.update(stale_drop);
    assert_eq!(app.message_selection(), Some(0));
    ui.ctrl(&mut app, "s");
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
    assert_eq!(app.project.entries.len(), 6);
    ui.ctrl(&mut app, "z");
    assert_eq!(
        app.traffic.intercept.draft(0, false),
        Some(original.as_str())
    );
    ui.ctrl(&mut app, "y");
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
    ui.ctrl(&mut app, "d");
    assert_eq!(
        app.traffic.intercept.draft(0, false),
        Some(raw.trim_end_matches("café"))
    );
    ui.ctrl(&mut app, "z");
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
    let redo = crate::shortcuts::tests::press("z", iced::keyboard::Modifiers::SHIFT);
    ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(redo)]);
    assert_eq!(
        app.traffic.intercept.draft(0, false),
        Some(raw.trim_end_matches("café"))
    );
    assert_eq!(app.project.entries[0].request, original);
}

#[test]
fn proxy_intercept_editor_follows_rows_and_preserves_originals() {
    use crate::traffic::{Event, intercept::Action as A};
    use iced::{
        keyboard::key::Named,
        widget::text_editor::{Action, Edit},
    };
    let mut app = workspace();
    let mut ui = Surface::new();
    app.go(Tab::Proxy, 0);
    let send = |app: &mut App, a| {
        let _ = app.update(M::Traffic(Event::Intercept(a)));
    };
    send(&mut app, A::LoadHistory);
    ui.named_key(&mut app, Named::ArrowDown);
    assert_eq!(app.message_selection(), Some(1));
    ui.named_key(&mut app, Named::Home);
    assert_eq!(app.message_selection(), Some(0));
    ui.named_key(&mut app, Named::Enter);
    let original = app.project.entries[0].clone();
    let replace = |app: &mut App, side: bool, raw: &str| {
        send(app, A::Input(0, side, Action::SelectAll));
        send(
            app,
            A::Input(0, side, Action::Edit(Edit::Paste(raw.to_owned().into()))),
        );
    };
    let request = "POST /copy?lang=id HTTP/1.1\r\nHost: docs.invalid\r\n\r\ntes";
    replace(&mut app, false, request);
    ui.named_key(&mut app, Named::ArrowDown);
    assert_eq!(app.message_selection(), Some(0));
    send(&mut app, A::Select(1));
    send(&mut app, A::Select(0));
    assert_eq!(app.traffic.intercept.draft(0, false), Some(request));
    send(&mut app, A::ShowResponse);
    send(&mut app, A::Edit);
    let response = "HTTP/1.1 202 Accepted\r\nX-Review: local\r\n\r\n";
    replace(&mut app, true, response);
    send(&mut app, A::ShowRequest);
    assert!(!app.dirty);
    ui.ctrl(&mut app, "s");
    assert_eq!(app.message_selection(), Some(6));
    assert_eq!(app.project.entries[0].request, original.request);
    assert_eq!(app.project.entries[0].response, original.response);
    let copy = &app.project.entries[6];
    assert_eq!(copy.edited, Some(true));
    assert_eq!(
        copy.request,
        "POST /copy?lang=id HTTP/1.1\r\nHost: docs.invalid\r\nContent-Length: 3\r\n\r\ntes"
    );
    assert_eq!(copy.response, response);
    assert_eq!(copy.method, "POST");
    assert_eq!(copy.url.as_str(), "https://docs.invalid/copy?lang=id");
    assert_eq!(copy.status, 202);
    assert!(app.dirty);
    send(&mut app, A::ForwardAll);
    assert_eq!(app.project.entries.len(), 7);
}

#[test]
fn proxy_intercept_scope_logging_notice_can_be_dismissed_and_reenabled() {
    use crate::settings::Event;
    use kibo::core::history_filter::ProxyLogging;

    let mut app = App::default();
    let mut ui = Surface::new();
    app.go(Tab::Proxy, 0);
    let mode = |app: &mut App, mode| {
        let _ = app.update(M::Settings(Event::ProxyLogging(mode)));
    };
    let click_notice = |ui: &mut Surface, app: &mut App, from_right: f32| {
        ui.click(
            app,
            app.width / app.zoom - from_right,
            157.,
            mouse::Button::Left,
        );
    };
    mode(&mut app, ProxyLogging::InScope);
    click_notice(&mut ui, &mut app, 95.);
    assert_eq!(app.project.proxy_logging, ProxyLogging::InScope); // Empty scope: no banner.

    app.project
        .scope
        .add("https://docs.invalid/", false, false)
        .unwrap();
    let _ = app.update(app.named_shortcut("Toggle interception on/off"));
    app.dirty = false;
    click_notice(&mut ui, &mut app, 32.);
    click_notice(&mut ui, &mut app, 95.);
    assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);
    assert!(!app.dirty); // Dismissal must not change the project's data.

    mode(&mut app, ProxyLogging::All);
    mode(&mut app, ProxyLogging::InScope);
    click_notice(&mut ui, &mut app, 95.);
    assert_eq!(app.project.proxy_logging, ProxyLogging::All);
    assert!(app.traffic.intercept.enabled);

    mode(&mut app, ProxyLogging::InScope);
    click_notice(&mut ui, &mut app, 32.);
    app.replace(app.project.clone(), "Next project".into());
    app.go(Tab::Proxy, 0);
    click_notice(&mut ui, &mut app, 95.);
    assert_eq!(app.project.proxy_logging, ProxyLogging::All);
}

#[test]
fn proxy_intercept_forward_menu_stays_below_both_notices() {
    use crate::traffic::{
        Event,
        intercept::{Action, Menu},
    };
    use kibo::core::history_filter::ProxyLogging;

    let mut app = workspace();
    let mut ui = Surface::new();
    app.go(Tab::Proxy, 0);
    app.project
        .scope
        .add("https://docs.invalid/", false, false)
        .unwrap();
    let _ = app.update(M::Settings(crate::settings::Event::ProxyLogging(
        ProxyLogging::InScope,
    )));
    let _ = app.update(M::Traffic(Event::Intercept(Action::LoadHistory)));
    assert!(app.intercept_waiting());
    ui.click(&mut app, 369., 205., mouse::Button::Left);
    assert_eq!(app.popup, Some(Popup::Intercept(Menu::Forward)));
    ui.click(&mut app, 400., 241., mouse::Button::Left);
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);
}

#[test]
fn proxy_intercept_toolbar_queue_and_history_use_the_same_selected_entry() {
    use crate::traffic::{
        Event,
        intercept::{Action, Menu},
    };
    use mouse::Button::Left;
    let mut app = workspace();
    app.go(Tab::Proxy, 0);
    let mut ui = Surface::new();
    ui.ctrl(&mut app, "t");
    assert!(app.traffic.intercept.enabled);
    app.queue_local_history(0..2);
    let _ = app.sync_panes();
    assert_eq!(app.message_selection(), Some(0));
    ui.click_label(&mut app, "https://docs.invalid/ab");
    assert_eq!(app.message_selection(), Some(1));
    ui.ctrl(&mut app, "f");
    assert_eq!(app.message_selection(), Some(0));
    ui.click(&mut app, 369., 174., Left);
    assert_eq!(app.popup, Some(Popup::Intercept(Menu::Forward)));
    let _ = app.update(M::Traffic(Event::Intercept(Action::ShowResponse)));
    assert!(app.intercept_response());
    ui.click(&mut app, 455., 174., Left);
    assert!(!app.intercept_waiting());
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1]);
    let _ = app.update(M::Traffic(Event::Intercept(Action::Restore)));
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1, 0]);
    assert_eq!(app.project.entries.len(), 6);
    assert!(!app.dirty);
}

#[test]
fn repeater_renames_in_place_and_blur_commits_before_changing_tabs() {
    use crate::drafts::{Command, Dialog, Event};
    use iced::keyboard::{self, Modifiers, key::Named};
    use mouse::Button::Left;
    let mut app = App::default();
    app.create_draft("one".into(), None);
    app.create_draft("two".into(), None);
    app.dirty = false;
    let mut ui = Surface::new();
    let rename = Some(Popup::Draft(Dialog::Rename));
    let show = M::DraftAction(Event::Strip(Command::Show(Dialog::Rename)));
    let _ = app.update(show.clone());
    ui.click(&mut app, 70., 94., Left);
    assert_eq!(app.popup, rename);
    let mut key = crate::shortcuts::tests::press("x", Modifiers::empty());
    if let keyboard::Event::KeyPressed {
        modifiers, text, ..
    } = &mut key
    {
        *modifiers = Modifiers::empty();
        *text = Some("x".into());
    }
    ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    assert!(!app.dirty);
    ui.named_key(&mut app, Named::Enter);
    assert!(app.popup.is_none());
    assert!(app.project.draft_info[1].name.contains('x'));
    assert_eq!(app.project.drafts, ["one", "two"]);
    let name = app.project.draft_info[1].name.clone();
    app.dirty = false;
    for (typed, key) in [("discard", Named::Escape), ("  ", Named::Enter)] {
        let _ = app.update(show.clone());
        ui.click(&mut app, 70., 94., Left);
        let _ = app.update(M::DraftAction(Event::Strip(Command::SetText(typed.into()))));
        ui.named_key(&mut app, key);
        assert_eq!(app.popup, None);
        assert_eq!(app.project.draft_info[1].name, name);
        assert!(!app.dirty);
    }
    let _ = app.update(show);
    ui.click(&mut app, 70., 94., Left);
    let _ = app.update(M::DraftAction(Event::Strip(Command::SetText(
        " Review ✓ ".into(),
    ))));
    ui.click(&mut app, 31., 94., Left);
    assert_eq!(app.draft, 0);
    assert_eq!(app.popup, None);
    assert_eq!(app.project.draft_info[1].name, "Review ✓");
    assert!(app.project.draft_info[0].name.is_empty());
    assert_eq!(app.editors[0].text(), "one");
}

#[test]
fn repeater_websocket_tab_menu_closes_only_other_members_of_its_group() {
    use crate::drafts::{Command as C, Dialog, Event};
    let mut app = App::default();
    app.create_socket_draft("keep socket".into());
    app.create_draft("close sibling".into(), None);
    app.create_draft("keep outside".into(), None);
    for cmd in [
        C::NewGroup(false),
        C::SetText("Local".into()),
        C::Check(0, true),
        C::Check(1, true),
        C::SaveGroup,
        C::Show(Dialog::Menu(0)),
    ] {
        let _ = app.update(M::DraftAction(Event::Strip(cmd)));
    }
    assert_eq!(app.popup, Some(Popup::Draft(Dialog::Menu(0))));
    let (x, y) = app.tab_menu_position(Dialog::Menu(0)).unwrap();
    let mut ui = Surface::new();
    ui.click(&mut app, x + 48., y + 196., mouse::Button::Left);

    assert_eq!(app.project.drafts, ["keep socket", "keep outside"]);
    assert!(app.socket_tab());
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.project.drafts.last().unwrap(), "close sibling");
}

#[test]
fn repeater_group_name_selects_first_member_and_only_chevron_folds() {
    use crate::drafts::{Command as C, Dialog, Event};
    use mouse::Button::{Left, Right};
    let mut app = App::default();
    for text in ["a", "b", "c"] {
        app.create_draft(text.into(), None);
    }
    for cmd in [
        C::NewGroup(false),
        C::SetText("Docs".into()),
        C::Check(0, true),
        C::Check(1, true),
        C::SaveGroup,
    ] {
        let _ = app.update(M::DraftAction(Event::Strip(cmd)));
    }
    let mut ui = Surface::new();
    let folded = |app: &App| app.project.draft_info[0].group.as_ref().unwrap().collapsed;
    app.dirty = false;
    ui.click(&mut app, 55., 94., Left);
    assert_eq!(app.draft, 0);
    assert_eq!(app.editors[0].text(), "a");
    assert!(!app.dirty && !folded(&app));
    ui.click(&mut app, 122., 94., Left);
    assert!(folded(&app));
    assert_eq!(app.draft, 2);
    ui.click(&mut app, 55., 94., Left);
    assert!(!folded(&app));
    ui.click(&mut app, 55., 94., Right);
    assert_eq!(app.popup, Some(Popup::Draft(Dialog::GroupMenu(0))));
}
impl Surface {
    fn named_key(&mut self, app: &mut App, named: iced::keyboard::key::Named) {
        use iced::keyboard::{
            Event, Key, Location, Modifiers,
            key::{NativeCode, Physical},
        };
        let key = Key::Named(named);
        self.input(
            app,
            Point::ORIGIN,
            &[iced::Event::Keyboard(Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: Physical::Unidentified(NativeCode::Unidentified),
                location: Location::Standard,
                modifiers: Modifiers::empty(),
                text: None,
                repeat: false,
            })],
        );
    }
    fn hover(&mut self, app: &mut App, x: f32, y: f32) {
        let position = Point::new(x, y);
        self.pointer(app, position, &[mouse::Event::CursorMoved { position }]);
    }
}

#[test]
fn menu_bar_switches_on_hover_opens_text_size_and_dismisses_outside() {
    use mouse::Button::Left;
    let mut app = App::default();
    let mut ui = Surface::new();
    ui.click(&mut app, 58., 17., Left);
    assert_eq!(app.popup, Some(Popup::Menu(crate::menubar::Menu::new(0))));
    let view = crate::tests::TestLayout::window(&app, app.main_window).point("View", 0);
    ui.hover(&mut app, view.x, view.y);
    assert_eq!(app.popup, Some(Popup::Menu(crate::menubar::Menu::new(4))));
    let size = crate::tests::TestLayout::window(&app, app.main_window).point("Text size", 0);
    ui.hover(&mut app, size.x, size.y);
    let zoom = crate::tests::TestLayout::window(&app, app.main_window).point("125%", 0);
    ui.click(&mut app, zoom.x, zoom.y, Left);
    assert_eq!(app.settings.store.current.zoom, 125);
    assert!(app.popup.is_none());
    ui.click(&mut app, 55., 16., Left);
    ui.click(&mut app, 620., 321., Left);
    assert!(app.popup.is_none());
    assert_eq!(app.tab, Tab::Dashboard);
}

#[cfg(windows)]
#[test]
fn long_project_title_keeps_help_clickable() {
    let mut app = App::default();
    app.settings.store.current.merge_title = true;
    app.dirty = true;
    let mut ui = Surface::new();
    app.width = 1280.;
    app.name = "Long project name ".repeat(20);
    ui.input(&mut app, Point::ORIGIN, &[]);
    let help = ui.label_point("Help").unwrap();
    ui.click(&mut app, help.x, help.y, mouse::Button::Left);
    assert_eq!(app.popup, Some(Popup::Menu(crate::menubar::Menu::new(6))));
}

#[test]
fn menu_at_minimum_size_keeps_every_zoom_choice_on_screen() {
    use mouse::Button::Left;
    let mut app = App {
        width: 840.,
        height: 540.,
        ..App::default()
    };
    let mut ui = Surface::new();
    let view = crate::tests::TestLayout::window(&app, app.main_window).point("View", 0);
    ui.click(&mut app, view.x, view.y, Left);
    let size = crate::tests::TestLayout::window(&app, app.main_window).point("Text size", 0);
    ui.hover(&mut app, size.x, size.y);
    let menu = crate::tests::TestLayout::window(&app, app.main_window);
    for choice in ["100%", "125%", "150%", "200%"] {
        menu.point(choice, 0);
    }
    let zoom = menu.point("200%", 0);
    ui.click(&mut app, zoom.x, zoom.y, Left);
    assert_eq!(app.settings.store.current.zoom, 200);
    assert!(app.popup.is_none());
}

#[test]
fn menu_keyboard_navigates_children_and_leaves_draft_unchanged() {
    use iced::keyboard::key::Named::*;
    let mut app = App::default();
    app.create_draft("keep".into(), None);
    let mut ui = Surface::new();
    ui.click(&mut app, 16., 223., mouse::Button::Left);
    for key in [
        // Wrap through Help and Engagement to reach View > Text size.
        F10, ArrowLeft, ArrowLeft, ArrowLeft, End, ArrowRight, End, ArrowUp, Enter,
    ] {
        ui.named_key(&mut app, key);
    }
    assert_eq!(app.settings.store.current.zoom, 150);
    assert!(app.popup.is_none());
    assert_eq!(app.editors[0].text(), "keep");
    for key in [F10, ArrowDown, ArrowDown, ArrowDown, ArrowRight, Escape] {
        ui.named_key(&mut app, key);
    }
    assert!(matches!(app.popup, Some(Popup::Menu(_))));
    ui.named_key(&mut app, Escape);
    assert!(app.popup.is_none());
    assert_eq!(app.editors[0].text(), "keep");
}

#[test]
fn text_size_accelerators_yield_to_tab_keys_and_reappear_when_unbound() {
    let mut app = App::default();
    let mut ui = Surface::new();
    ui.ctrl(&mut app, "=");
    assert_eq!(app.tab, Tab::Target);
    ui.ctrl(&mut app, "-");
    assert_eq!(app.tab, Tab::Dashboard);
    let keys = &mut app.settings.store.current.hotkeys;
    keys.assign(keys.bound("Ctrl+Equals").unwrap(), "Ctrl+J".into());
    keys.assign(keys.bound("Ctrl+Minus").unwrap(), String::new());
    ui.ctrl(&mut app, "=");
    assert_eq!(app.settings.store.current.zoom, 125);
    ui.ctrl(&mut app, "-");
    assert_eq!(app.settings.store.current.zoom, 100);
    assert_eq!(app.tab, Tab::Dashboard);
    ui.ctrl(&mut app, "j");
    assert_eq!(app.tab, Tab::Target);
}
#[test]
fn websocket_row_context_sends_clicked_message_to_decoder() {
    use crate::edit_menu::Menu;
    let mut app = App {
        project: Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"wss://example.invalid/demo"},"response":{"status":101},
            "_webSocketMessages":[{"type":"send","opcode":1,"data":"first"},{"type":"receive","opcode":1,"data":"second"}]}
        ]}}"#).unwrap(),
        ..App::default()
    };
    app.go(Tab::Proxy, 2);
    let mut ui = Surface::new();
    ui.click(&mut app, 355., 214., mouse::Button::Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Frame((0, 1)))));
    ui.click(&mut app, 420., 404., mouse::Button::Left);
    assert_eq!(app.tab, Tab::Decoder);
    assert_eq!(app.project.decoder_input, "second");
    assert!(app.popup.is_none());
}
#[test]
fn target_definition_widgets_sort_select_and_open_project_findings() {
    let mut app = workspace();
    app.width = 1280.;
    app.height = 800.;
    app.go(Tab::Target, 2);
    let mut ui = Surface::new();
    ui.click(&mut app, 100., 192., mouse::Button::Left);
    assert_eq!(app.traffic.definitions.selected, Some(0));
    ui.click(&mut app, 100., 218., mouse::Button::Left);
    assert_eq!(app.traffic.definitions.selected, Some(3));
    ui.click(&mut app, 100., 241., mouse::Button::Left);
    assert_eq!(app.traffic.definitions.selected, Some(2));
    ui.click(&mut app, 1060., 134., mouse::Button::Left);
    assert_eq!((app.tab, app.page()), (Tab::Dashboard, 2));
    assert!(!app.dirty);
}

#[test]
fn target_scope_widgets_add_an_entry_toggle_and_remove_it() {
    use crate::tests::TestLayout;
    use mouse::Button::Left;
    let mut app = workspace();
    app.go(Tab::Target, 1);
    let mut ui = Surface::new();
    let add = TestLayout::window(&app, app.main_window).point("Add", 0);
    ui.click(&mut app, add.x, add.y, Left);
    assert!(app.scope_modal(app.main_window));
    ui.click(&mut app, 551., 394., Left);
    for c in "https://example.invalid/".chars() {
        let mut key =
            crate::shortcuts::tests::press(&c.to_string(), iced::keyboard::Modifiers::empty());
        if let iced::keyboard::Event::KeyPressed {
            modifiers, text, ..
        } = &mut key
        {
            *modifiers = iced::keyboard::Modifiers::empty();
            *text = Some(c.to_string().into());
        }
        ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    }
    let ok = TestLayout::window(&app, app.main_window).point("OK", 0);
    ui.click(&mut app, ok.x, ok.y, Left);
    assert_eq!(app.project.scope.rules().len(), 1);
    assert_eq!(
        app.project.scope.rules()[0].prefix(),
        "https://example.invalid/"
    );
    assert!(!app.scope_modal(app.main_window));
    let layout = TestLayout::window(&app, app.main_window);
    let enabled = layout.checkbox("Enabled", "https://example.invalid/");
    ui.click(&mut app, enabled.x, enabled.y, Left);
    assert!(!app.project.scope.rules()[0].enabled);
    let remove = layout.point("Remove", 0);
    ui.click(&mut app, remove.x, remove.y, Left);
    assert!(app.project.scope.is_empty());
}

#[test]
fn organizer_filter_widgets_stage_tool_changes_and_apply_on_close() {
    use mouse::Button::Left;
    let mut app = workspace();
    app.project.entries[1].annotation = Some(kibo::Annotation {
        source_tool: "Proxy".into(),
        ..Default::default()
    });
    app.project.entries[3].annotation = Some(kibo::Annotation {
        source_tool: "Logger".into(),
        ..Default::default()
    });
    app.go(Tab::Organizer, 0);
    let _ = app.sync_panes();
    let mut ui = Surface::new();
    ui.click(&mut app, 480., 170., Left);
    assert_eq!(app.popup, Some(Popup::Filter));
    ui.click(&mut app, 1092., 278., Left);
    assert_eq!(app.filtered(), [3, 1]);
    ui.click(&mut app, 1155., 584., Left);
    assert_eq!(app.popup, None);
    assert_eq!(app.filtered(), [3]);
    assert!(!app.dirty);
}
#[test]
fn typing_in_selected_organizer_note_cell_updates_the_full_editor() {
    use crate::traffic::Field::*;
    use mouse::Button::Left;
    let mut app = workspace();
    app.project.entries[1].annotation = Some(kibo::Annotation::default());
    app.go(Tab::Organizer, 0);
    let order = &mut app.traffic.order[Tab::Organizer as usize];
    for f in [
        SavedAt,
        ReviewStatus,
        Source,
        Method,
        Host,
        Path,
        Query,
        Count,
        Status,
        BodySize,
    ] {
        order.show(Tab::Organizer, f, false);
    }
    let _ = app.sync_panes();
    let mut ui = Surface::new();
    ui.click(&mut app, 710., 232., Left);
    let mut key = crate::shortcuts::tests::press("x", iced::keyboard::Modifiers::empty());
    if let iced::keyboard::Event::KeyPressed {
        modifiers, text, ..
    } = &mut key
    {
        *modifiers = iced::keyboard::Modifiers::empty();
        *text = Some("X".into());
    }
    ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    assert_eq!(
        app.project.entries[1].annotation.as_ref().unwrap().notes,
        "X"
    );
    assert_eq!(app.traffic.notes.buffer.text(), "X");
    assert!(app.dirty);
}
#[test]
fn custom_column_widgets_open_from_more_preview_and_save_the_default() {
    let mut app = workspace();
    app.go(Tab::Proxy, 1);
    let mut ui = Surface::new();
    ui.click_glyph(&mut app, "\u{e712}", "⋮");
    assert_eq!(app.popup, Some(Popup::Export));
    ui.click_label(&mut app, "Add custom column");
    assert_eq!(app.popup, Some(Popup::CustomColumn));
    ui.click_label(&mut app, "Name");
    let mut key = crate::shortcuts::tests::press("x", iced::keyboard::Modifiers::empty());
    if let iced::keyboard::Event::KeyPressed {
        modifiers, text, ..
    } = &mut key
    {
        *modifiers = iced::keyboard::Modifiers::empty();
        *text = Some("X".into());
    }
    ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    ui.click_label(&mut app, "OK");
    assert_eq!(app.popup, None);
    assert_eq!(app.project.history_columns.len(), 1);
    assert_eq!(app.project.history_columns[0].name, "X");
    assert!(
        app.project.history_columns[0]
            .source
            .as_deref()
            .unwrap()
            .contains("statusCode()")
    );
    ui.click_glyph(&mut app, "\u{e712}", "⋮");
    ui.click_label(&mut app, "Table layout");
    assert_eq!(app.popup, Some(Popup::TableLayout));
    ui.click_label(&mut app, "Down");
    ui.click_label(&mut app, "Done");
    assert_eq!(app.popup, None);
}
#[test]
fn proxy_history_idle_frames_and_pending_appends_keep_the_workspace_stable() {
    use iced_runtime::core::renderer::Headless as _;
    let mut app = workspace();
    app.project
        .entries
        .resize(260, app.project.entries[1].clone());
    crate::tests::finish(&mut app, M::Go(Tab::Proxy, 1));
    let mut ui = Surface::new();
    let frame = |ui: &mut Surface, app: &mut App| {
        ui.input(app, Point::new(200., 210.), &[]);
        let size = Size::new(app.width as u32, app.height as u32);
        let mut pixels = ui.renderer.screenshot(size, 1., iced::Color::WHITE);
        // The footer shows live performance counters.
        pixels.truncate((size.width * (size.height - 44) * 4) as usize);
        pixels
    };
    let first = frame(&mut ui, &mut app);
    for event in [M::DiagnosticBeat, M::Ignore, M::DiagnosticBeat] {
        assert!(crate::tests::finish(&mut app, event).is_empty());
        let next = frame(&mut ui, &mut app);
        assert!(next == first, "idle redraw changed the history workspace");
    }
    app.project.entries.push(app.project.entries[1].clone());
    let _pending = app.update(M::Ignore);
    assert_eq!(app.traffic.index.progress(), Some(260));
    let next = frame(&mut ui, &mut app);
    let changed = next.iter().zip(&first).position(|(a, b)| a != b);
    assert_eq!(
        changed, None,
        "unfinished append changed the history workspace"
    );
}

#[test]
fn proxy_history_scrolls_through_all_rows_and_selects_the_last_one() {
    check_history_scroll(Tab::Proxy, 1);
}

#[test]
fn logger_scrolls_through_all_rows_and_selects_the_last_one() {
    check_history_scroll(Tab::Logger, 0);
}

fn check_history_scroll(tab: Tab, page: usize) {
    use crate::traffic::{Event, Field};
    use mouse::{Button::Left, Event::WheelScrolled, ScrollDelta::Pixels};
    let mut app = workspace();
    app.project.entries[0].url.set_path("/last-row");
    app.project.entries[0].url.set_query(None);
    app.project
        .entries
        .resize(425, app.project.entries[1].clone());
    crate::tests::finish(&mut app, M::Go(tab, page));
    let mut ui = Surface::new();
    let point = Point::new(125., 228.);
    ui.input(&mut app, point, &[]);
    assert!(ui.label_point("Next ›").is_none());
    assert!(ui.label_point("‹ Previous").is_none());
    assert!(ui.label_point("/last-row").is_none());
    ui.pointer(
        &mut app,
        point,
        &[WheelScrolled {
            delta: Pixels { x: 0., y: -12000. },
        }],
    );
    ui.input(&mut app, point, &[]);
    assert!(app.traffic.table_scroll > 400. * 20.);
    let last = ui.label_point("/last-row").expect("last row in viewport");
    assert!(ui.label_point("Next ›").is_none());
    assert!(ui.label_point("‹ Previous").is_none());
    let y = last.y - app.traffic.table_scroll;
    assert!((180.0..400.0).contains(&y), "row at {last:?}, y={y}");
    ui.click(&mut app, last.x, y, Left);
    assert_eq!(app.message_selection(), Some(0));
    assert_eq!(app.traffic.offset, 0);
    crate::tests::finish(&mut app, M::Traffic(Event::Sort(Field::Number)));
    assert_eq!(app.traffic.table_scroll, 0.);
    assert_eq!(app.message_selection(), Some(0));
}

fn socket_history_workspace(count: usize) -> App {
    let mut app = workspace();
    app.project = Project::from_har(
        br#"{"log":{"entries":[{
        "request":{"method":"GET","url":"wss://example.invalid/fixture"},
        "response":{"status":101},
        "_webSocketMessages":[{"type":"receive","opcode":1,"data":"text"}]
    }]}}"#,
    )
    .unwrap();
    let frames = &mut app.project.entries[0].frames;
    frames.resize(count, frames[0].clone());
    let _ = app.update(M::Go(Tab::Proxy, 2));
    app
}

#[test]
fn web_socket_history_scrolls_to_last_row_and_toggles_the_header() {
    use mouse::{Button::Left, Event::WheelScrolled, ScrollDelta::Pixels};
    let mut app = socket_history_workspace(425);
    let mut ui = Surface::new();
    let point = Point::new(125., 228.);
    ui.input(&mut app, point, &[]);
    assert!(ui.label_point("Next ›").is_none());
    assert!(ui.label_point("‹ Previous").is_none());
    ui.pointer(
        &mut app,
        point,
        &[WheelScrolled {
            delta: Pixels { x: 0., y: -12000. },
        }],
    );
    ui.input(&mut app, point, &[]);
    assert!(app.traffic.frame_scroll > 400. * 21.);
    let last = ui.label_point("425").expect("last frame in viewport");
    let y = last.y - app.traffic.frame_scroll;
    ui.click(&mut app, last.x, y, Left);
    assert_eq!(app.selected_frames(), [(0, 424)]);
    let header = ui.label_point("#").unwrap();
    ui.click(&mut app, header.x, header.y, Left);
    assert_eq!(app.traffic.frame_scroll, 0.);
    assert_eq!(app.selected_frames(), [(0, 424)]);
}

#[test]
fn proxy_history_all_headers_show_both_sort_directions() {
    let mut http = workspace();
    crate::tests::finish(&mut http, M::Go(Tab::Proxy, 1));
    let mut sockets = socket_history_workspace(3);
    let check = |app: &mut App, names: &[&str]| {
        app.width = 2200.;
        let mut ui = Surface::new();
        ui.input(app, Point::ORIGIN, &[]);
        for name in names {
            for arrow in ["▲", "▼"] {
                let point = ui
                    .label_point(name)
                    .unwrap_or_else(|| panic!("missing {name}"));
                ui.click(app, point.x, point.y, mouse::Button::Left);
                ui.input(app, Point::ORIGIN, &[]);
                assert!(
                    ui.label_point(arrow).is_some(),
                    "expected {arrow} after clicking {name}"
                );
            }
        }
    };
    check(
        &mut http,
        &[
            "#",
            "Host",
            "Method",
            "URL",
            "Params",
            "Edited",
            "Status code",
            "Length",
            "MIME type",
            "Extension",
            "Title",
            "Notes",
            "TLS",
            "IP",
            "Cookies",
            "Time",
            "Listener port",
            "Start response timer",
        ],
    );
    check(
        &mut sockets,
        &[
            "URL",
            "Direction",
            "Edited",
            "Length",
            "Notes",
            "TLS",
            "Time",
            "Listener port",
            "WebSocket ID",
            "#",
        ],
    );
}

#[test]
fn proxy_history_header_clicks_toggle_number_host_and_time() {
    let mut app = workspace();
    app.width = 2048.;
    app.project.entries.truncate(3);
    for (entry, (host, day)) in
        app.project
            .entries
            .iter_mut()
            .zip([("b.invalid", 3), ("c.invalid", 1), ("a.invalid", 2)])
    {
        entry.url.set_host(Some(host)).unwrap();
        entry.time = format!("2026-01-0{day}T12:00:00Z");
    }
    crate::tests::finish(&mut app, M::Go(Tab::Proxy, 1));
    let mut ui = Surface::new();
    for (name, asc) in [("#", [0, 1, 2]), ("Host", [2, 0, 1]), ("Time", [1, 2, 0])] {
        let mut desc = asc;
        desc.reverse();
        for expected in [asc, desc] {
            ui.input(&mut app, Point::ORIGIN, &[]);
            let point = ui
                .label_point(name)
                .unwrap_or_else(|| panic!("missing {name} header"));
            ui.click(&mut app, point.x, point.y, mouse::Button::Left);
            assert_eq!(app.filtered(), expected, "{name}");
        }
    }
}

impl Surface {
    fn label_point(&mut self, label: &str) -> Option<Point> {
        use iced::advanced::graphics::text::Text;
        self.renderer
            .layers()
            .iter()
            .flat_map(|layer| &layer.text)
            .flat_map(|item| item.as_slice())
            .find_map(|text| {
                let Text::Paragraph {
                    paragraph,
                    position,
                    ..
                } = text
                else {
                    return None;
                };
                let paragraph = paragraph.upgrade()?;
                let run = paragraph.buffer().layout_runs().next()?;
                (run.text == label).then(|| Point::new(position.x + 4., position.y + 4.))
            })
    }

    fn click_label(&mut self, app: &mut App, label: &str) {
        self.input(app, Point::ORIGIN, &[]);
        let point = self
            .label_point(label)
            .unwrap_or_else(|| panic!("{label} is not visible"));
        self.click(app, point.x, point.y, mouse::Button::Left);
    }

    fn click_glyph(&mut self, app: &mut App, code: &str, fallback: &str) {
        let target = if cfg!(windows) { code } else { fallback };
        self.click_label(app, target);
    }
}

#[test]
fn proxy_history_filter_widgets_apply_only_on_request_and_toggle_without_resetting() {
    use mouse::Button::Left;
    let mut app = workspace();
    app.go(Tab::Proxy, 1);
    let mut ui = Surface::new();
    ui.click(&mut app, 180., 133., Left);
    assert_eq!(app.popup, Some(Popup::Filter));
    ui.click_label(&mut app, "Hide not-found items");
    assert_eq!(app.filtered().len(), 6);
    ui.click_label(&mut app, "Apply & close");
    assert!(app.popup.is_none());
    assert_eq!(app.filtered(), [5, 3, 2, 1, 0]);
    ui.click_label(&mut app, "Filter on");
    assert_eq!(app.filtered().len(), 6);
    ui.click_label(&mut app, "Filter on");
    assert_eq!(app.filtered(), [5, 3, 2, 1, 0]);
    ui.click_glyph(&mut app, "\u{e897}", "?");
    assert_eq!(app.popup, Some(Popup::HistoryHelp));
}
#[test]
fn matching_widgets_toggle_scope_and_reorder_the_enabled_rule() {
    use mouse::Button::Left;
    let mut app = workspace();
    app.go(Tab::Proxy, 3);
    let mut ui = Surface::new();
    ui.click(&mut app, 62., 216., Left);
    assert!(app.project.match_rules.http_in_scope);
    assert!(!app.project.match_rules.websocket_in_scope);
    ui.click(&mut app, 197., 276., Left);
    assert!(app.project.match_rules.http[0].enabled);
    ui.click(&mut app, 99., 367., Left);
    assert!(app.project.match_rules.http[1].enabled);
    ui.click(&mut app, 99., 309., Left);
    assert!(app.project.match_rules.http.iter().all(|r| !r.enabled));
    ui.click(&mut app, 62., 505., Left);
    assert!(app.project.match_rules.websocket_in_scope);
}
#[test]
fn inspector_apply_edits_the_selected_text_through_widgets() {
    use mouse::Button::Left;
    let mut app = workspace();
    app.create_draft("SGVsbG8%3D".into(), Some(0));
    let mut ui = Surface::new();
    ui.click(&mut app, 50., 262., Left);
    ui.ctrl(&mut app, "a");
    assert_eq!(app.editors[0].selection().as_deref(), Some("SGVsbG8%3D"));
    ui.click(&mut app, 1040., 512., Left);
    ui.ctrl(&mut app, "a");
    let mut key = crate::shortcuts::tests::press("x", iced::keyboard::Modifiers::empty());
    if let iced::keyboard::Event::KeyPressed {
        modifiers, text, ..
    } = &mut key
    {
        *modifiers = iced::keyboard::Modifiers::empty();
        *text = Some("x".into());
    }
    ui.input(&mut app, Point::ORIGIN, &[iced::Event::Keyboard(key)]);
    assert_eq!(app.project.drafts[0], "SGVsbG8%3D");
    ui.click(&mut app, 1235., 566., Left);
    assert_eq!(app.project.drafts[0].to_lowercase(), "ea%3d%3d");
}

#[test]
fn repeater_tab_clicks_select_rename_and_open_menus() {
    use crate::drafts::Dialog;
    use mouse::Button::{Left, Right};

    let mut app = App {
        width: 1280.,
        height: 800.,
        ..App::default()
    };
    for name in ["a", "b", "c"] {
        app.create_draft(name.into(), None);
    }
    let mut ui = Surface::new();
    ui.click(&mut app, 30., 94., Right);
    assert_eq!(app.draft, 0);
    assert_eq!(app.popup, Some(Popup::Draft(Dialog::Menu(0))));
    let _ = app.update(M::Dismiss);
    ui.click(&mut app, 78., 94., Left);
    ui.click(&mut app, 78., 94., Left);
    assert_eq!(app.draft, 1);
    assert_eq!(app.popup, Some(Popup::Draft(Dialog::Rename)));
    let _ = app.update(M::Dismiss);
    ui.click(&mut app, 1255., 94., Left);
    assert_eq!(app.popup, Some(Popup::Draft(Dialog::Plus)));
}
#[test]
fn dashboard_filter_and_card_buttons_use_separate_click_targets() {
    let mut app = App {
        width: 1280.,
        height: 800.,
        ..App::default()
    };
    let mut ui = Surface::new();
    ui.click(&mut app, 42., 181., mouse::Button::Left);
    assert_eq!(app.popup, Some(crate::Popup::TaskFilter));
    ui.click(&mut app, 57., 276., mouse::Button::Left);
    assert_eq!(app.task_filter, 2);
    assert_eq!(app.popup, None);
    ui.click(&mut app, 331., 252., mouse::Button::Left);
    assert!(app.paused);
    ui.click(&mut app, 354., 252., mouse::Button::Left);
    assert_eq!(app.popup, Some(crate::Popup::TaskActions));
    ui.click(&mut app, 245., 322., mouse::Button::Left);
    assert_eq!(app.page(), 2);
}

#[test]
fn rendered_status_bar_switches_panels_selects_a_row_and_closes_without_switching_tools() {
    let mut app = workspace();
    app.go(Tab::Repeater, 0);
    let mut ui = Surface::new();
    for (width, height) in [(1280., 800.), (850., 560.)] {
        app.width = width;
        app.height = height;
        ui.click(&mut app, 35., height - 20., mouse::Button::Left);
        assert_eq!(app.dock.panel, Some(Panel::Log));
        ui.click(&mut app, 115., height - 20., mouse::Button::Left);
        assert_eq!(app.dock.panel, Some(Panel::Issues));
        let top = app.workspace_height() - 40. + crate::traffic::GAP;
        ui.click(&mut app, 160., top + 109., mouse::Button::Left);
        assert_eq!(app.dock.focus, Some(0));
        ui.click(&mut app, 160., top + 109., mouse::Button::Right);
        assert_eq!(app.popup, Some(Popup::Dock(Dialog::Actions)));
        ui.click(&mut app, 82., 55., mouse::Button::Left);
        assert!(app.popup.is_none());
        ui.click(&mut app, width - 20., top + 15., mouse::Button::Left);
        assert_eq!(app.dock.panel, None);
        assert_eq!(app.tab, Tab::Repeater);
    }
}

fn workspace() -> App {
    let mut app = super::super::tests::sample();
    app.project.import_issues(br#"<issues>
        <issue><time>2026-08-01T12:30:00+07:00</time><title>Review</title><source>Archive</source><severity>High</severity><path>/a</path></issue>
        <issue><time>2026-08-01T09:00:00Z</time><title>Review</title><severity>Low</severity><path>/b</path></issue>
        <issue><title>Note</title><severity>Medium</severity><confidence>Tentative</confidence></issue>
    </issues>"#).unwrap();
    app.project.header_audit = Some(HeaderAudit {
        checked_responses: 1,
        findings: vec![Issue {
            title: "Local".into(),
            severity: "Information".into(),
            ..Default::default()
        }],
    });
    app
}
fn update(app: &mut App, e: E) {
    let _ = app.update(send(e));
}
fn rows(app: &App) -> Vec<usize> {
    app.dock
        .layout
        .rows(app.issues())
        .iter()
        .map(|(id, _)| *id)
        .collect()
}

#[test]
fn panels_leave_workspace_state_alone_and_restore_closes_the_dock() {
    let mut app = workspace();
    app.go(Tab::Proxy, 1);
    app.search = "docs.invalid".into();
    app.traffic.offset = 25;
    let before = app.workspace_height();
    update(&mut app, E::Toggle(Panel::Issues));
    assert_eq!(app.workspace_height(), before - 325.);
    update(&mut app, E::Search("archive".into()));
    update(&mut app, E::Select(0));
    update(&mut app, E::Toggle(Panel::Log));
    assert_eq!(app.dock.panel, Some(Panel::Log));
    update(&mut app, E::Toggle(Panel::Log));
    assert_eq!(app.workspace_height(), before);
    update(&mut app, E::Toggle(Panel::Issues));
    assert_eq!(app.dock.focus, Some(0));
    assert_eq!(app.dock.layout.search, "archive");
    assert_eq!(
        (app.tab, app.page(), app.search.as_str(), app.traffic.offset),
        (Tab::Proxy, 1, "docs.invalid", 25)
    );
    update(&mut app, E::Restore);
    assert_eq!(app.dock.panel, None);
    assert_eq!(app.tab, Tab::Dashboard);
    assert!(!app.dirty);
}

#[test]
fn filtered_rows_use_original_ids_for_sorting_ranges_and_reports() {
    let mut app = workspace();
    update(&mut app, E::Toggle(Panel::Issues));
    update(&mut app, E::Sort(0));
    assert_eq!(rows(&app), [2, 3, 0, 1]);
    update(&mut app, E::Sort(5));
    assert_eq!(rows(&app), [0, 2, 1, 3]);
    update(&mut app, E::Select(2));
    update(&mut app, E::Modifiers(keyboard::Modifiers::SHIFT));
    update(&mut app, E::Select(3));
    assert_eq!(app.dock.selection, BTreeSet::from([1, 2, 3]));
    update(&mut app, E::Modifiers(keyboard::Modifiers::COMMAND));
    update(&mut app, E::Select(1));
    update(&mut app, E::Context(2));
    assert_eq!(app.dock.chosen, BTreeSet::from([2, 3]));
    assert_eq!(
        app.report_items(Selection::Chosen)
            .iter()
            .map(|x| x.title.as_str())
            .collect::<Vec<_>>(),
        ["Note", "Local"]
    );
    let _ = app.update(report::open(Selection::Chosen));
    assert_eq!(app.popup, Some(Popup::Report));
    let _ = app.update(M::Dismiss);
    update(&mut app, E::Search("  REView  ".into()));
    assert!(app.dock.selection.is_empty());
    assert_eq!(rows(&app), [0, 1]);
    update(&mut app, E::Severity(0, false));
    assert_eq!(rows(&app), [1]);
    update(&mut app, E::Search("tentative".into()));
    assert_eq!(rows(&app), [2]);
    assert!(!app.dirty);
}

#[test]
fn layout_keeps_one_column_and_resets_hidden_sort() {
    let mut app = workspace();
    update(&mut app, E::Sort(5));
    for i in 0..7 {
        update(&mut app, E::Show(i, false));
    }
    assert_eq!(app.dock.layout.hidden.iter().filter(|h| !**h).count(), 1);
    assert_eq!(rows(&app), [0, 1, 2, 3]);
    update(&mut app, E::Defaults);
    assert_eq!(app.dock.layout.hidden, [false; 7]);
}

#[test]
fn group_marks_survive_reopen_and_restore_exact_reported_labels() {
    let mut app = workspace();
    update(&mut app, E::Actions(Selection::Group(0)));
    assert_eq!(app.dock.chosen, BTreeSet::from([0, 1]));
    update(&mut app, E::Mark(true));
    assert!(app.dirty);
    let dir = tempdir().unwrap();
    let path = dir.path().join("review.osrust");
    app.project.create(&path).unwrap();
    app.replace(Project::load(&path).unwrap(), "Review".into());
    assert_eq!(app.issues().filter(|i| i.false_positive()).count(), 2);
    assert_eq!(
        app.issues()
            .filter(|i| kibo::issue_report::Plan::default().includes(i))
            .count(),
        2
    );
    update(&mut app, E::Actions(Selection::Group(1)));
    update(&mut app, E::Mark(false));
    assert_eq!(
        app.issues()
            .map(|i| i.severity.as_str())
            .collect::<Vec<_>>(),
        ["High", "Low", "Medium", "Information"]
    );
    assert!(app.issues().all(|i| i.reported_severity.is_none()));
    assert_eq!(app.project.issues[0].time, "2026-08-01T12:30:00+07:00");
}

#[test]
fn deletion_requires_confirmation_and_keeps_exchanges_and_other_findings() {
    let mut app = workspace();
    update(&mut app, E::Select(1));
    update(&mut app, E::Modifiers(keyboard::Modifiers::COMMAND));
    update(&mut app, E::Select(3));
    update(&mut app, E::Context(1));
    update(&mut app, E::Delete);
    assert_eq!(app.issues().count(), 4);
    let _ = app.update(M::Toggle(Popup::Dock(Dialog::Delete)));
    let _ = app.update(M::Dismiss);
    update(&mut app, E::Delete);
    assert!(!app.dirty);
    update(&mut app, E::Context(1));
    let _ = app.update(M::Toggle(Popup::Dock(Dialog::Delete)));
    update(&mut app, E::Delete);
    assert_eq!(app.issues().count(), 2);
    assert_eq!(app.project.issues[0].path, "/a");
    assert_eq!(app.project.issues[1].title, "Note");
    assert!(
        app.project
            .header_audit
            .as_ref()
            .unwrap()
            .findings
            .is_empty()
    );
    assert_eq!(app.project.entries.len(), 6);
    assert!(app.dock.chosen.is_empty() && app.dock.focus.is_none() && app.dirty);
}

#[test]
fn new_review_invalidates_pending_selection_and_does_not_mark_the_replacement() {
    let mut app = workspace();
    update(&mut app, E::Context(3));
    let _ = app.update(M::Review);
    update(&mut app, E::Mark(true));
    assert!(app.dock.focus.is_none() && app.dock.chosen.is_empty());
    assert!(app.issues().all(|i| !i.false_positive()));
}

#[test]
fn repeated_events_fold_only_adjacent_entries_and_clear_the_shared_log() {
    let mut app = workspace();
    for a in [
        Activity::ProjectOpened,
        Activity::ProjectSaved,
        Activity::ProjectOpened,
        Activity::ProjectOpened,
    ] {
        app.events.record(a);
    }
    let rows = view::log_rows(&app.events);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].2, 2);
    assert_eq!(rows[1].1, Activity::ProjectSaved);
    assert_eq!(app.events.newest().len(), 4);
    let _ = app.update(M::ClearEvents);
    assert!(view::log_rows(&app.events).is_empty());
}

#[test]
fn rendered_divider_drag_and_reset_change_the_actual_dock_height() {
    let mut app = workspace();
    let mut ui = Surface::new();
    update(&mut app, E::Toggle(Panel::Log));
    let original = app.workspace_height();
    let start = Point::new(255., original - 38.);
    let end = Point::new(start.x, start.y + 62.);
    ui.pointer(
        &mut app,
        start,
        &[mouse::Event::ButtonPressed(mouse::Button::Left)],
    );
    ui.pointer(
        &mut app,
        end,
        &[mouse::Event::CursorMoved { position: end }],
    );
    ui.pointer(
        &mut app,
        end,
        &[mouse::Event::ButtonReleased(mouse::Button::Left)],
    );
    assert_eq!(app.workspace_height(), original + 62.);
    ui.click(&mut app, end.x, end.y, mouse::Button::Right);
    assert_eq!(app.workspace_height(), original);
}

#[test]
fn all_tools_can_show_both_panels_at_small_and_normal_window_sizes() {
    let mut app = workspace();
    let mut ui = Surface::new();
    for (width, height) in [(850., 560.), (1280., 800.)] {
        app.width = width;
        app.height = height;
        for tab in Tab::ALL {
            app.go(tab, 0);
            for panel in [Panel::Issues, Panel::Log] {
                update(&mut app, E::Toggle(panel));
                app.traffic.sizes.set(tab, Part::Bottom, Some(2000.));
                assert!(app.workspace_height() >= 310.);
                ui.pointer(&mut app, Point::ORIGIN, &[]);
                for dialog in [
                    Dialog::Columns,
                    Dialog::Filter,
                    Dialog::Actions,
                    Dialog::Delete,
                ] {
                    drop(app.dock_dialog(dialog));
                }
            }
        }
    }
}

#[test]
fn scrolling_a_saved_response_does_not_steal_focus_from_the_draft_editor() {
    use mouse::{Button::Left, Event::WheelScrolled, ScrollDelta::Pixels};
    let mut app = workspace();
    app.project.entries[0].response = "sample response\n".repeat(700);
    app.create_draft("draft notes".into(), Some(0));
    app.dirty = false;
    let mut ui = Surface::new();
    ui.click(&mut app, 58., 262., Left);
    ui.ctrl(&mut app, "a");
    assert_eq!(app.editors[0].selection().as_deref(), Some("draft notes"));
    let point = Point::new(620., 398.);
    ui.pointer(
        &mut app,
        point,
        &[WheelScrolled {
            delta: Pixels { x: 0., y: -6800. },
        }],
    );
    assert!(!app.traffic.active_response);
    assert_eq!(app.editors[0].selection().as_deref(), Some("draft notes"));
    assert!(!app.dirty);
}

fn editor_selection_points(
    ui: &mut Surface,
    start_needle: &str,
    start_byte: usize,
    end_needle: &str,
    end_byte: usize,
) -> (Point, Point) {
    use iced::advanced::graphics::text::Text;
    let mut start = None;
    let mut end = None;
    for layer in ui.renderer.layers() {
        for item in &layer.text {
            for text in item.as_slice() {
                let (position, editor_buf, para_buf) = match text {
                    Text::Editor {
                        editor, position, ..
                    } => (*position, editor.upgrade(), None),
                    Text::Paragraph {
                        paragraph,
                        position,
                        ..
                    } => (*position, None, paragraph.upgrade()),
                    _ => continue,
                };
                let buffer = if let Some(ref e) = editor_buf {
                    e.buffer()
                } else if let Some(ref p) = para_buf {
                    p.buffer()
                } else {
                    continue;
                };
                for run in buffer.layout_runs() {
                    let y = position.y + run.line_top + run.line_height * 0.5;
                    if start.is_none()
                        && run.text.contains(start_needle)
                        && let Some(g) = run
                            .glyphs
                            .iter()
                            .find(|g| g.start <= start_byte && start_byte < g.end)
                    {
                        start = Some(Point::new(position.x + g.x + 0.5, y));
                    }
                    if end.is_none()
                        && run.text.contains(end_needle)
                        && let Some(g) = run
                            .glyphs
                            .iter()
                            .filter(|g| g.start < end_byte)
                            .last()
                    {
                        end = Some(Point::new(position.x + g.x + g.w - 0.5, y));
                    }
                }
            }
        }
    }
    (
        start.unwrap_or_else(|| panic!("missing start glyph for {start_needle:?}")),
        end.unwrap_or_else(|| panic!("missing end glyph for {end_needle:?}")),
    )
}

#[test]
fn dragging_message_text_and_opening_its_menu_preserves_the_selected_bytes() {
    use crate::{edit_menu::Menu, message_view::Action};
    use mouse::Button::{Left, Right};
    let mut app = workspace();
    app.project.entries[0].response = "Café 北京\nSecond line\nThird".into();
    app.create_draft("Local draft".into(), Some(0));
    let _ = app.update(M::Pane(true, Action::Mode(crate::message_view::Mode::Raw)));
    let mut ui = Surface::new();
    ui.input(&mut app, Point::ORIGIN, &[]);
    let (start, end) =
        editor_selection_points(&mut ui, "Café 北京", 0, "Second line", "Second".len());
    ui.pointer(&mut app, start, &[mouse::Event::ButtonPressed(Left)]);
    ui.pointer(
        &mut app,
        end,
        &[mouse::Event::CursorMoved { position: end }],
    );
    ui.pointer(&mut app, end, &[mouse::Event::ButtonReleased(Left)]);
    assert_eq!(app.panes[1].selection(), Some("Café 北京\nSecond"));
    let menu_point = Point::new((end.x - 4.).max(start.x), end.y);
    ui.click(&mut app, menu_point.x, menu_point.y, Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Saved(true))));
    assert_eq!(app.context_point, menu_point);
    assert_eq!(app.panes[1].copied("all"), "Café 北京\nSecond");
    let _ = app.update(M::Dismiss);
    ui.click(&mut app, 115., 276., Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Draft)));
    ui.click(&mut app, 148., 636., Left);
    assert_eq!(app.editors[0].selection().as_deref(), Some("Local draft"));
    assert!(app.popup.is_none());
}

#[test]
fn double_and_triple_click_select_a_word_or_line_even_with_wrapping_off() {
    use crate::message_view::{Action, Mode};
    let mut app = workspace();
    app.project.entries[0].response = "One café here\nTwo words".into();
    app.create_draft("Local".into(), Some(0));
    let _ = app.update(M::Pane(true, Action::Mode(Mode::Raw)));
    let _ = app.update(M::Pane(true, Action::Wrap));
    // Batch consecutive presses in one frame so parallel test load never trips the 300ms double-click timeout.
    Surface::new().clicks(&mut app, 567., 257., mouse::Button::Left, 2);
    assert_eq!(app.panes[1].selection(), Some("café"));
    Surface::new().clicks(&mut app, 567., 257., mouse::Button::Left, 3);
    assert_eq!(app.panes[1].selection(), Some("One café here"));
    let _ = app.update(M::Pane(true, Action::Mode(Mode::Hex)));
    assert_eq!(app.panes[1].selection(), None);
}

#[test]
fn ctrl_r_copies_the_selected_request_from_proxy_and_target_even_from_response() {
    use mouse::Button::Left;
    let mut app = App {
        project: Project::from_har(br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://example.invalid/docs"},"response":{"status":200}},
            {"request":{"method":"POST","url":"https://example.invalid/draft","headers":[{"name":"Content-Type","value":"text/plain"}],"postData":{"text":"Local document"}},"response":{"status":201,"content":{"text":"Document saved"}}},
            {"request":{"method":"GET","url":"https://example.invalid/guide"},"response":{"status":200}}
        ]}}"#).unwrap(),
        ..App::default()
    };
    let mut ui = Surface::new();
    let request = app.project.entries[1].request.clone();
    assert!(
        request.starts_with("POST /draft")
            && request.contains("Content-Type: text/plain")
            && request.ends_with("Local document")
    );
    for (tab, page, row, response_x, response_y) in
        [(Tab::Proxy, 1, 212., 540., 451.), (Tab::Target, 0, 277., 700., 471.)]
    {
        let _ = app.update(M::Go(tab, page));
        ui.click(&mut app, 440., row, Left);
        assert_eq!(app.message_selection(), Some(1));
        ui.click(&mut app, response_x, response_y, Left);
        assert!(app.traffic.active_response);
        let count = app.project.drafts.len();
        ui.ctrl(&mut app, "r");
        assert_eq!(app.tab, Tab::Repeater);
        assert_eq!(app.project.drafts.len(), count + 1);
        assert!(!app.showing_tool_intro());
        assert_eq!(app.draft, count);
        assert_eq!(app.draft_source(), Some(1));
        assert_eq!(app.project.drafts[count], request);
        assert_eq!(app.editors[0].text(), request);
        assert!(!app.traffic.active_response);
    }
    assert_eq!(app.project.entries[1].request, request);
    let _ = app.update(M::Go(Tab::Proxy, 1));
    ui.click(&mut app, 1050., 132., Left);
    ui.ctrl(&mut app, "r");
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts.len(), 3);
    assert_eq!(app.project.drafts[2], request);
    let _ = app.update(M::Go(Tab::Target, 0));
    ui.click(&mut app, 700., 471., mouse::Button::Right);
    ui.ctrl(&mut app, "r");
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts.len(), 4);
    assert_eq!(app.project.drafts[3], request);
}

#[test]
fn row_context_and_rebound_shortcut_use_the_visible_exchange_only() {
    use crate::edit_menu::Menu;
    let mut app = workspace();
    let _ = app.update(M::Go(Tab::Proxy, 1));
    let mut ui = Surface::new();
    ui.click(&mut app, 460., 212., mouse::Button::Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Saved(false))));
    assert_eq!(app.message_selection(), Some(4));
    ui.click(&mut app, 506., 239., mouse::Button::Left);
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.draft_source(), Some(4));
    assert_eq!(app.project.drafts[0], app.project.entries[4].request);
    let _ = app.update(M::Go(Tab::Target, 0));
    let keys = &mut app.settings.store.current.hotkeys;
    let action = keys.bound("Ctrl+R").unwrap();
    keys.assign(action, "Ctrl+J".into());
    app.search = "no-match".into();
    ui.ctrl(&mut app, "j");
    assert_eq!(app.tab, Tab::Target);
    app.search.clear();
    ui.ctrl(&mut app, "r");
    assert_eq!(app.tab, Tab::Target);
    let source = app.message_selection().unwrap();
    ui.ctrl(&mut app, "j");
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.draft_source(), Some(source));
    assert_eq!(app.project.drafts.len(), 2);
}

#[test]
fn decoder_help_and_stage_menus_are_reachable_from_the_widget_tree() {
    use crate::{decoder, edit_menu::Menu};
    use mouse::Button::{Left, Right};

    let mut app = App::default();
    app.go(Tab::Decoder, 0);
    app.set_decoder_input("SGVsbG8=".into());
    let _ = app.decoder_event(decoder::Event::Smart(0));
    let mut ui = Surface::new();
    ui.click_label(&mut app, "?");
    assert_eq!(app.popup, Some(Popup::DecoderHelp));
    let _ = app.update(M::Dismiss);
    ui.input(&mut app, Point::ORIGIN, &[]);
    let (stage1, _) = editor_selection_points(&mut ui, "Hello", 0, "Hello", 5);
    ui.click(&mut app, stage1.x, stage1.y, Right);
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Decoder(1))));
    ui.ctrl(&mut app, "a");
    assert!(app.popup.is_none());
    ui.input(&mut app, Point::ORIGIN, &[]);
    let (stage0, _) = editor_selection_points(&mut ui, "SGVsbG8=", 0, "SGVsbG8=", 8);
    ui.click(&mut app, stage0.x, stage0.y, Left);
    ui.click(&mut app, stage0.x, stage0.y, Right);
    ui.ctrl(&mut app, "a");
    assert!(app.decoder.has_selection());
    ui.ctrl(&mut app, "x");
    assert!(app.project.decoder_input.is_empty());
    ui.ctrl(&mut app, "z");
    assert_eq!(app.project.decoder_input, "SGVsbG8=");
    ui.ctrl(&mut app, "y");
    assert!(app.project.decoder_input.is_empty());
}

#[test]
fn smart_decode_changes_only_the_highlighted_request_one_layer_at_a_time() {
    use mouse::Button::Left;
    for line_numbers in [true, false] {
        let mut app = workspace();
        app.settings.store.current.line_numbers = line_numbers;
        app.create_draft("name=SGVsbG8%3D".into(), Some(0));
        let mut ui = Surface::new();
        ui.input(&mut app, Point::ORIGIN, &[]);
        let (start, end) = editor_selection_points(
            &mut ui,
            "name=SGVsbG8%3D",
            "name=".len(),
            "name=SGVsbG8%3D",
            "name=SGVsbG8%3D".len(),
        );
        ui.pointer(&mut app, start, &[mouse::Event::ButtonPressed(Left)]);
        ui.pointer(
            &mut app,
            end,
            &[mouse::Event::CursorMoved { position: end }],
        );
        ui.pointer(&mut app, end, &[mouse::Event::ButtonReleased(Left)]);
        assert_eq!(app.editors[0].selection().as_deref(), Some("SGVsbG8%3D"));
        for expected in ["SGVsbG8=", "Hello", "Hello"] {
            ui.ctrl(&mut app, "d");
            assert_eq!(app.project.drafts[0], format!("name={expected}"));
            assert_eq!(app.editors[0].selection().as_deref(), Some(expected));
        }
        ui.ctrl(&mut app, "z");
        assert_eq!(app.project.drafts[0], "name=SGVsbG8=");
        ui.ctrl(&mut app, "z");
        assert_eq!(app.project.drafts[0], "name=SGVsbG8%3D");
        ui.ctrl(&mut app, "y");
        assert_eq!(app.project.drafts[0], "name=SGVsbG8=");
        assert_eq!(app.draft_source(), Some(0));
    }
}

#[test]
fn smart_decode_previews_the_selected_saved_response_and_leaves_the_request_alone() {
    use crate::message_view::{Action, Mode};
    let mut app = workspace();
    app.project.entries[0].response = "SGVsbG8%3D".into();
    app.create_draft("draft".into(), Some(0));
    let _ = app.update(M::Pane(true, Action::Mode(Mode::Raw)));
    app.dirty = false;
    let mut ui = Surface::new();
    ui.click(&mut app, 555., 257., mouse::Button::Left);
    ui.ctrl(&mut app, "a");
    ui.ctrl(&mut app, "d");
    assert_eq!(app.popup, Some(Popup::Decoded));
    assert_eq!(app.drafts.decoded, "SGVsbG8=");
    ui.ctrl(&mut app, "d");
    assert_eq!(app.drafts.decoded, "Hello");
    ui.ctrl(&mut app, "c");
    assert_eq!(app.popup, None);
    assert!(app.drafts.decoded.is_empty());
    assert_eq!(app.editors[0].text(), "draft");
    assert_eq!(app.project.entries[0].response, "SGVsbG8%3D");
    assert!(!app.dirty);
}

#[test]
fn ctrl_d_deletes_only_without_a_selection_and_decodes_selected_text() {
    let mut app = App::default();
    app.create_draft("first\nSGVsbG8=".into(), None);
    let mut ui = Surface::new();
    ui.click(&mut app, 11., 261., mouse::Button::Left);
    ui.ctrl(&mut app, "d");
    assert_eq!(app.project.drafts[0], "SGVsbG8=");
    ui.ctrl(&mut app, "a");
    assert_eq!(app.editors[0].selection().as_deref(), Some("SGVsbG8="));
    ui.ctrl(&mut app, "d");
    assert_eq!(app.project.drafts[0], "Hello");
    assert_eq!(app.editors[0].selection().as_deref(), Some("Hello"));
}

#[test]
fn ctrl_and_shift_select_requests_in_display_order_and_right_click_keeps_the_range() {
    use mouse::Button::{Left, Right};
    let mut app = workspace();
    let mut ui = Surface::new();
    for (tab, page) in [(Tab::Proxy, 1), (Tab::Target, 0)] {
        let _ = app.update(M::Go(tab, page));
        ui.input(&mut app, Point::ORIGIN, &[]);
        let top = if tab == Tab::Target {
            ui.label_point("Method").unwrap().y + 23.
        } else {
            192.
        };
        let order = app.filtered();
        let expected = [order[0], order[2], order[3]];
        ui.click(&mut app, 440., top + 60., Left);
        update(&mut app, E::Modifiers(keyboard::Modifiers::SHIFT));
        ui.click(&mut app, 440., top + 40., Left);
        update(&mut app, E::Modifiers(keyboard::Modifiers::COMMAND));
        ui.click(&mut app, 440., top, Left);
        update(&mut app, E::Modifiers(keyboard::Modifiers::default()));
        ui.click(&mut app, 440., top + 40., Right);
        assert_eq!(app.selected_requests(), expected);
        assert_eq!(
            app.selected_urls(),
            expected
                .map(|i| app.project.entries[i].url.as_str())
                .join("\n")
        );
        let first = app.project.drafts.len();
        ui.ctrl(&mut app, "r");
        assert_eq!(app.tab, Tab::Repeater);
        assert_eq!(app.project.drafts.len(), first + 3);
        for (pos, i) in expected.into_iter().enumerate() {
            assert_eq!(
                app.project.drafts[first + pos],
                app.project.entries[i].request
            );
            assert_eq!(app.project.draft_info[first + pos].source, Some(i));
        }
    }
}

#[test]
fn deselecting_or_filtering_table_rows_never_opens_hidden_requests() {
    let mut app = workspace();
    let mut ui = Surface::new();
    let _ = app.update(M::Go(Tab::Proxy, 1));
    ui.click(&mut app, 440., 192., mouse::Button::Left);
    update(&mut app, E::Modifiers(keyboard::Modifiers::COMMAND));
    ui.click(&mut app, 440., 192., mouse::Button::Left);
    ui.ctrl(&mut app, "r");
    assert!(app.project.drafts.is_empty());
    ui.click(&mut app, 440., 192., mouse::Button::Left);
    ui.click(&mut app, 440., 212., mouse::Button::Left);
    assert_eq!(app.selected_requests(), [5, 4]);
    let _ = app.update(M::Search("q=2".into()));
    ui.ctrl(&mut app, "r");
    assert_eq!(app.project.drafts.len(), 1);
    assert_eq!(app.draft_source(), Some(2));
}

#[test]
fn history_menus_color_the_range_and_edit_only_the_first_note() {
    use crate::{edit_menu::Menu, traffic::Event as History};
    use kibo::core::Highlight;
    use mouse::Button::{Left, Right};
    for (tab, page) in [(Tab::Proxy, 1), (Tab::Target, 0)] {
        let mut app = workspace();
        let mut ui = Surface::new();
        let _ = app.update(M::Go(tab, page));
        ui.input(&mut app, Point::ORIGIN, &[]);
        let top = if tab == Tab::Target {
            ui.label_point("Method").unwrap().y + 23.
        } else {
            192.
        };
        let order = app.filtered();
        ui.click(&mut app, 440., top, Left);
        update(&mut app, E::Modifiers(keyboard::Modifiers::SHIFT));
        ui.click(&mut app, 440., top + 20., Left);
        update(&mut app, E::Modifiers(keyboard::Modifiers::default()));
        ui.click(&mut app, 440., top, Right);
        ui.click(&mut app, 505., top + 109., Left);
        assert_eq!(app.popup, Some(Popup::Editor(Menu::Highlight)));
        ui.click(&mut app, 505., top + 53., Left);
        assert_eq!(app.popup, None);
        assert!(app.dirty);
        for (index, &id) in order.iter().enumerate() {
            let e = &app.project.entries[id];
            assert_eq!(e.highlight, (index < 2).then_some(Highlight::Red));
            assert!(e.annotation.is_none());
        }
        ui.click(&mut app, 440., top + 20., Right);
        ui.click(&mut app, 505., top + 20. + 82., Left);
        assert_eq!(app.popup, Some(Popup::HistoryNote(order[0])));
        let _ = app.update(M::Traffic(History::NoteChanged("Periksa ✓".into())));
        let _ = app.update(M::Traffic(History::SaveNote(order[0])));
        assert_eq!(
            app.project.entries[order[0]]
                .annotation
                .as_ref()
                .unwrap()
                .notes,
            "Periksa ✓"
        );
        assert!(app.project.entries[order[1]].annotation.is_none());
    }
}

#[test]
fn performance_diagnostics_and_coalesced_thousand_entry_indexing_preserve_all_rows() {
    let mut app = crate::traffic::tests::sample();
    let sample_entry = app.project.entries[1].clone();
    app.project.entries.clear();
    app.project.entries.resize(1000, sample_entry);
    app.tab = Tab::Logger;
    app.pages[Tab::Logger as usize] = 0;

    let before = crate::workers::diagnostics();
    let mut ui = Surface::new();
    let batches = crate::tests::finish(&mut app, M::Ignore);
    ui.input(&mut app, Point::ORIGIN, &[]);
    let after = crate::workers::diagnostics();

    // 1,000 entries indexed across 8 batches of 128 without dropping any entry, while
    // update count, render count, and CPU draw count are tracked separately.
    assert_eq!(app.project.entries.len(), 1000);
    assert_eq!(app.filtered().len(), 1000);
    assert_eq!(batches.len(), 8);
    assert!(after.update_count >= before.update_count + batches.len());
    assert!(after.view_count > before.view_count);
    assert!(after.draw_count > before.draw_count);

    // Performance toggle refreshes RAM reading immediately and status details report pool & listener metrics.
    let _ = app.update(M::Settings(crate::settings::Event::Change(
        crate::settings::Change::Memory(false),
    )));
    assert!(app.dock.memory.is_none());
    let _ = app.update(M::Settings(crate::settings::Event::Change(
        crate::settings::Change::Memory(true),
    )));
    if cfg!(any(windows, target_os = "linux")) {
        assert!(app.dock.memory.is_some());
    }
    let summary = crate::workers::summary();
    let details = crate::workers::details();
    let listener = app.settings.listener_metrics();
    assert!(summary.contains("Workers "), "{summary}");
    assert!(summary.contains("Q "), "{summary}");
    assert!(summary.contains("Draw "), "{summary}");
    assert!(details.contains("Update:"), "{details}");
    assert!(details.contains("View build:"), "{details}");
    assert!(details.contains("CPU draw peak:"), "{details}");
    assert!(
        listener.contains("HTTP queued:") && listener.contains("Queue RAM:"),
        "{listener}"
    );
}

#[test]
fn real_engine_and_ui_severity_revision_keeps_single_entry_evidence_and_attribution() {
    use kibo::core::http_service::HttpService;
    use kibo::core::issue::{Confidence, Issue as CoreIssue, Severity};
    use kibo::core::suite_context::SuiteContext;

    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].request = "GET /a/b?q=1 HTTP/1.1\r\nHost: docs.invalid\r\n\r\n".into();
    app.project.entries[0].response =
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc\r\nContent-Type: text/html\r\n\r\nok".into();
    // Real passive header audit engine produces attributed findings from captured traffic.
    let _ = app.update(M::Review);
    let audit = app
        .project
        .header_audit
        .as_ref()
        .expect("real header audit");
    assert!(!audit.findings.is_empty());
    assert!(audit.findings.iter().all(|f| f.source == "Header review"));

    // Real SuiteContext finding F with evidence E and source S synced into the UI project.
    let ctx = SuiteContext::new(std::sync::Arc::new(kibo::core::settings::Settings::new(
        Default::default(),
    )))
    .unwrap();
    let mut details = CoreIssue::builder("Reflected XSS");
    details.severity = Severity::Medium;
    details.confidence = Confidence::Firm;
    details.service = Some(HttpService::new("docs.invalid", 443, true));
    details.path = "/search".into();
    details.param = Some("q".into());
    details.evidence = "<svg onload=alert(1)>".into();
    details.cwe = 79;
    let mut finding = details.build();
    finding.set_source("Live audit");
    assert!(ctx.add_issue(finding));

    app.project.issues.clear();
    assert_eq!(ctx.sync_issues_to_project(&mut app.project), (1, 0));
    assert_eq!(app.project.issues.len(), 1);

    // Revise severity through the Iced dock Actions popup (F stays one entry with E and S).
    update(&mut app, E::Toggle(Panel::Issues));
    update(&mut app, E::Select(0));
    update(&mut app, E::Actions(Selection::Chosen));
    assert_eq!(app.popup, Some(Popup::Dock(Dialog::Actions)));
    update(&mut app, E::SetSeverity("High".into()));

    assert_eq!(app.project.issues.len(), 1);
    let revised = &app.project.issues[0];
    assert_eq!(revised.severity, "High");
    assert_eq!(revised.reported_severity.as_deref(), Some("Medium"));
    assert_eq!(revised.revision(), 2);
    assert!(revised.is_revision());
    assert_eq!(revised.evidence, "<svg onload=alert(1)>");
    assert_eq!(revised.source, "Live audit");
    assert!(revised.is_found_by("Live audit"));

    // Render Log & Advisory tabs and verify persistence roundtrip.
    let _ = app.update(M::Traffic(crate::traffic::Event::Finding(
        crate::traffic::issues::Action::Detail(crate::traffic::issues::Detail::Log),
    )));
    drop(app.view());

    let encoded = serde_json::to_string(&app.project).unwrap();
    let reloaded: kibo::Project = serde_json::from_str(&encoded).unwrap();
    let saved = &reloaded.issues[0];
    assert_eq!(saved.severity, "High");
    assert_eq!(saved.reported_severity.as_deref(), Some("Medium"));
    assert_eq!(saved.revision(), 2);
    assert_eq!(saved.evidence, "<svg onload=alert(1)>");
    assert_eq!(saved.source, "Live audit");
    assert!(saved.is_found_by("Live audit"));
}

#[test]
fn iced_ui_launches_pure_rust_crawl_and_active_scan_on_dedicated_thread() {
    use kibo::engine::rust_scanner::{ScanMode, ScanPhase};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        drop(listener.set_nonblocking(true));
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut conn, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            drop(conn.set_nonblocking(false));
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let target = first.split_whitespace().nth(1).unwrap_or("/");
            let has_proxy_cookie = req.lines().any(|l| {
                l.to_ascii_lowercase().starts_with("cookie:") && l.contains("sid=real_ui_cookie_99")
            });
            let (status, ctype, body) = if !has_proxy_cookie {
                (
                    "401 Unauthorized",
                    "text/plain",
                    "Login required".to_owned(),
                )
            } else if target == "/" {
                (
                    "200 OK",
                    "text/html",
                    r#"<html><body><a href="/products?id=1">Products</a></body></html>"#.to_owned(),
                )
            } else if target.starts_with("/products") {
                if target.contains("kibov7x") {
                    ("200 OK", "text/html", "<html>kibov7x<'\"</html>".to_owned())
                } else if target.contains("%27") || target.contains('\'') {
                    (
                        "500 Internal Server Error",
                        "text/html",
                        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version".to_owned(),
                    )
                } else {
                    ("200 OK", "text/html", "<html>Product 1</html>".to_owned())
                }
            } else {
                ("404 Not Found", "text/plain", "not found".to_owned())
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(reply.as_bytes());
        }
    });

    let mut app = crate::App::default();
    app.project.entries.push(kibo::core::Entry {
        transaction_id: Some("proxy:auth".into()),
        tool: Some("Proxy".into()),
        http_encoding: [
            kibo::core::bytes::PayloadEncoding::Utf8,
            kibo::core::bytes::PayloadEncoding::Utf8,
        ],
        original_http_encoding: None,
        response_bytes: None,
        server_ip: None,
        listener_port: Some(8080),
        edited: None,
        time: String::new(),
        duration_ms: None,
        method: "GET".into(),
        url: url::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        status: 200,
        request: format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=real_ui_cookie_99\r\n\r\n"
        ),
        response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nok".into(),
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    });
    let _ = app.update(M::Toggle(Popup::Task));
    assert_eq!(app.popup, Some(Popup::Task));
    drop(app.view());

    let _ = app.update(M::ScanSeedChanged(format!("http://127.0.0.1:{port}/")));
    let _ = app.update(M::ScanModeSelected(ScanMode::CrawlAndAudit));
    let _ = app.update(M::StartAutoScan);

    assert!(app.popup.is_none());
    assert!(app.auto_scan.is_running());
    drop(app.view());

    let deadline = Instant::now() + Duration::from_secs(10);
    while app.auto_scan.is_running() && Instant::now() < deadline {
        let _ = app.update(M::AutoScanPump);
        thread::sleep(Duration::from_millis(15));
    }

    stop.store(true, Ordering::Release);
    drop(srv.join());

    assert!(!app.auto_scan.is_running());
    let progress = app.auto_scan.progress.as_ref().expect("scan progress");
    assert_eq!(progress.phase, ScanPhase::Finished);
    assert!(
        app.project
            .entries
            .iter()
            .any(|e| e.url.path() == "/products")
    );
    assert!(
        app.project.issues.iter().any(
            |i| i.title == "Cross-site scripting (reflected)" && i.source == "Rust active scan"
        )
    );
    assert!(
        app.project
            .issues
            .iter()
            .any(|i| i.title == "SQL injection (error-based)" && i.cwe == "89")
    );
    assert!(
        app.events
            .newest()
            .any(|(_, ev)| matches!(ev, Activity::AutoScan { .. }))
    );
    drop(app.view());
}

#[test]
fn scanner_03_duplicate_findings_across_polls_and_reload_do_not_double_count() {
    use kibo::core::scan_task::DashboardTask;
    use kibo::engine::rust_scanner::{LiveScanConfig, LiveScanHandle, ScanMode, ScanPhase};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let ascan_polls = Arc::new(AtomicUsize::new(0));
    let ascan_polls_srv = Arc::clone(&ascan_polls);

    let srv = thread::spawn(move || {
        drop(listener.set_nonblocking(true));
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut conn, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            drop(conn.set_nonblocking(false));
            let mut buf = [0u8; 4096];
            let n = conn.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let body = if path.starts_with("/JSON/core/view/version/") {
                r#"{"version":"2.16.0"}"#.to_owned()
            } else if path.starts_with("/JSON/context/action/newContext/") {
                r#"{"contextId":"1"}"#.to_owned()
            } else if path.starts_with("/JSON/ascan/action/scan/") {
                r#"{"scan":"7"}"#.to_owned()
            } else if path.starts_with("/JSON/ascan/view/status/") {
                let n = ascan_polls_srv.fetch_add(1, Ordering::Relaxed);
                if n == 0 {
                    r#"{"status":"50"}"#.to_owned()
                } else {
                    r#"{"status":"100"}"#.to_owned()
                }
            } else if path.starts_with("/JSON/core/view/messages/") {
                r#"{"messages":[]}"#.to_owned()
            } else if path.starts_with("/JSON/core/view/alerts/")
                || path.starts_with("/JSON/alert/view/alerts/")
            {
                // Deliver duplicate records for the same finding F across rows/polls.
                format!(
                    r#"{{"alerts":[{{"id":"1","alert":"SQL injection (error-based)","risk":"High","confidence":"Certain","url":"http://127.0.0.1:{port}/search?q=1","param":"q","evidence":"SQL syntax error","cweid":"89"}},{{"id":"2","alert":"SQL injection (error-based)","risk":"High","confidence":"Certain","url":"http://127.0.0.1:{port}/search?q=1","param":"q","evidence":"SQL syntax error","cweid":"89"}}]}}"#
                )
            } else {
                r#"{"Result":"OK"}"#.to_owned()
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(reply.as_bytes());
        }
    });

    let mut app = crate::App::default();
    let id = app.allocate_task_id();
    let dash_task = DashboardTask {
        id,
        kind: kibo::core::scan_task::Type::Audit,
        title: "Duplicate check".into(),
        configuration: ScanMode::ActiveAuditOnly.label().into(),
        scope: format!("http://127.0.0.1:{port}/search?q=1"),
        ..Default::default()
    };
    app.tasks.push(dash_task);
    app.selected_task = Some(id);
    app.auto_scan.task_id = Some(id);
    let mut cfg = LiveScanConfig::new(
        format!("http://127.0.0.1:{port}/search?q=1"),
        ScanMode::ActiveAuditOnly,
    );
    cfg.zap_url = Some(format!("http://127.0.0.1:{port}"));
    cfg.poll_interval = Duration::from_millis(10);
    app.auto_scan.handle = Some(LiveScanHandle::start(cfg).unwrap());

    let deadline = Instant::now() + Duration::from_secs(10);
    while app.auto_scan.is_running() && Instant::now() < deadline {
        let _ = app.update(M::AutoScanPump);
        thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    drop(srv.join());

    assert!(!app.auto_scan.is_running());
    assert_eq!(
        app.auto_scan.progress.as_ref().map(|p| p.phase),
        Some(ScanPhase::Finished)
    );
    // Only one F exists, attributed to Scan {id}, and task/notification counts are 1 (never 2).
    assert_eq!(app.project.issues.len(), 1);
    assert!(app.project.issues[0].is_found_by(&format!("Scan {id}")));
    assert_eq!(app.task_by_id(id).unwrap().issues_found, 1);
    assert_eq!(
        app.events
            .newest()
            .filter_map(|(_, ev)| match ev {
                Activity::AutoScan { urls, issues } => Some((urls, issues)),
                _ => None,
            })
            .collect::<Vec<_>>(),
        vec![(0, 1)]
    );

    // Save/reload roundtrip + re-ingesting F preserves single F linked to Scan {id}.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reload.osrust");
    app.project.save(&path).unwrap();
    let mut reloaded = kibo::Project::load(&path).unwrap();
    let duplicate = app.project.issues[0].clone();
    let (added_new, _) = reloaded.upsert_issue(duplicate);
    assert!(!added_new);
    assert_eq!(reloaded.issues.len(), 1);
    assert!(reloaded.issues[0].is_found_by(&format!("Scan {id}")));
    assert_eq!(
        reloaded
            .tasks
            .iter()
            .find(|t| t.id == id)
            .unwrap()
            .issues_found,
        1
    );
}

#[test]
fn multi_select_and_manual_evidence_bind_actions_and_counts_by_id() {
    let mut app = workspace();
    let total = app.issues().count();
    update(&mut app, E::Toggle(Panel::Issues));
    // Sort by Severity ascending: Review(High,0), Note(Medium,2), Review(Low,1), Local(Info,3).
    update(&mut app, E::Sort(5));
    assert_eq!(rows(&app), [0, 2, 1, 3]);

    // Multi-select non-contiguous original IDs after sorting: id 2 and id 1.
    update(&mut app, E::Select(2));
    update(&mut app, E::Modifiers(keyboard::Modifiers::COMMAND));
    update(&mut app, E::Select(1));
    update(&mut app, E::Actions(Selection::Chosen));
    assert_eq!(app.dock.chosen, BTreeSet::from([1, 2]));
    update(&mut app, E::Mark(true));
    assert_eq!(app.issues().filter(|i| i.false_positive()).count(), 2);
    assert!(app.issues().nth(0).is_some_and(|i| !i.false_positive()));
    assert!(app.issues().nth(3).is_some_and(|i| !i.false_positive()));

    // Record a manual issue with explicit evidence text and inspect Dashboard/Dock views.
    let _ = app.update(
        crate::traffic::intercept::open_history_issue_with_evidence_command(
            0,
            "manual-proof".into(),
        ),
    );
    assert_eq!(
        app.popup,
        Some(Popup::Intercept(
            crate::traffic::intercept::Menu::RecordIssue
        ))
    );
    let _ = app.update(M::Traffic(crate::traffic::Event::Intercept(
        crate::traffic::intercept::Action::Issue(crate::traffic::intercept::IssueEvent::Title(
            "Manual evidence".into(),
        )),
    )));
    let _ = app.update(M::Traffic(crate::traffic::Event::Intercept(
        crate::traffic::intercept::Action::Issue(crate::traffic::intercept::IssueEvent::Save),
    )));
    assert_eq!(app.issues().count(), total + 1);
    let saved = app.project.issues.last().expect("saved manual issue");
    assert_eq!(saved.title, "Manual evidence");
    assert_eq!(saved.evidence, "manual-proof");
    drop(app.view());
}

#[test]
fn intruder_workspace_otattack_roundtrip_tab_isolation_and_job_spec_stay_consistent() {
    use crate::tools::{Event::Review, attack_results, intruder::Event as I};
    use kibo::intruder::{AttackType, attack_file};

    let dir = tempfile::tempdir().unwrap();
    let ot_path = dir.path().join("tab_a.otattack");
    let bad_path = dir.path().join("broken.otattack");
    std::fs::write(&bad_path, b"not-an-otattack").unwrap();

    let mut app = workspace();
    let _ = app.update(M::Go(Tab::Intruder, 0));
    let _ = app.update(M::Tool(Review(I::TargetUrl("https://alpha.test".into()))));
    let _ = app.update(M::Tool(Review(I::AttackType(AttackType::ClusterBomb))));
    app.tools.workspace.tab_mut().positions.set_marked_text(
        "POST /login?user=§admin§&role=§guest§ HTTP/1.1\r\nHost: alpha.test\r\n\r\n",
    );
    app.tools.workspace.tab_mut().payloads.sets[0].simple.items = vec!["root".into()];
    app.tools.workspace.tab_mut().payloads.sets[1].simple.items = vec!["user".into()];
    app.tools.workspace.tab_mut().sync_positions();

    // Open second tab B with distinct target/type/request
    let _ = app.update(M::Tool(Review(I::New)));
    let _ = app.update(M::Tool(Review(I::TargetUrl("https://beta.test".into()))));
    let _ = app.update(M::Tool(Review(I::AttackType(AttackType::Sniper))));
    app.tools
        .workspace
        .tab_mut()
        .positions
        .set_marked_text("GET /beta?id=§1§ HTTP/1.1\r\nHost: beta.test\r\n\r\n");

    // Save project with both tabs and restore into fresh App
    app.sync_intruder_project();
    let mut restored = App {
        project: app.project.clone(),
        ..App::default()
    };
    restored.restore_intruder();
    assert_eq!(restored.tools.workspace.sheets.len(), 2);
    assert_eq!(
        restored.tools.workspace.sheets[0]
            .tab
            .target
            .service()
            .host(),
        "alpha.test"
    );
    assert_eq!(
        restored.tools.workspace.sheets[0].tab.positions.attack_type,
        AttackType::ClusterBomb
    );
    assert_eq!(
        restored.tools.workspace.sheets[1]
            .tab
            .target
            .service()
            .host(),
        "beta.test"
    );
    assert_eq!(
        restored.tools.workspace.sheets[1].tab.positions.attack_type,
        AttackType::Sniper
    );

    // Failed config import preserves Tab A & Tab B untouched
    let snapshot_a = restored.tools.workspace.sheets[0].tab.export_config_text();
    let _ = restored.update(M::Tool(Review(I::Select(0))));
    assert!(!restored.tools.workspace.apply_config("corrupt text"));
    assert_eq!(
        restored.tools.workspace.sheets[0].tab.export_config_text(),
        snapshot_a
    );

    // Build real AttackJobSpec from Tab A
    let spec = restored
        .tools
        .workspace
        .tab_mut()
        .build_job_spec(
            1,
            &restored.project.resource_pools,
            None,
            Default::default(),
            false,
        )
        .expect("Tab A builds a real AttackJobSpec");
    assert_eq!(spec.attack_type, AttackType::ClusterBomb);
    assert_eq!(spec.positions, 2);

    // Save & reopen .otattack archive, and handle corrupt .otattack error without clearing open tabs
    let sample_rows = vec![kibo::intruder::attack_file::SavedResult {
        number: 1,
        payload: Some("root".into()),
        service: Some(spec.service.clone()),
        request: None,
        response: None,
        status: 200,
        length: 42,
        sent_at: 1,
        first_byte: 2,
        millis: 5,
        error: String::new(),
        comment: String::new(),
        extra: Vec::new(),
    }];
    attack_file::write_file(&ot_path, "Tab A Attack", &[], &[], &sample_rows).unwrap();
    let loaded = attack_file::read_file(&ot_path).map_err(|e| e.to_string());
    let _ = attack_results::open_saved_result(&mut restored, &ot_path, loaded);
    assert_eq!(restored.attack_runs.windows.len(), 1);

    let err_load = attack_file::read_file(&bad_path).map_err(|e| e.to_string());
    let _ = attack_results::open_saved_result(&mut restored, &bad_path, err_load);
    assert!(restored.status.contains("Could not open the attack"));
    assert_eq!(restored.tools.workspace.sheets.len(), 2);
}
