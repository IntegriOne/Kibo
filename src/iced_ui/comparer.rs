//! The two lists share the same immutable byte blobs. Each comparison window
//! owns a snapshot so closing a row cannot change a result already on screen.
mod manual;
mod result;
use super::{App, Message as M, View, widgets::*};
use iced::{
    Color, Fill, Task,
    widget::{column, *},
    window,
};
use kibo::comparer::{Item, diff::Mode};
use kibo::core::bytes;
pub(super) use result::{Comparison, WindowEvent};

impl Comparison {
    /// Keep the two snapshots local to the result window. Opening the window
    /// leaves both the active editor and the project's Comparer lists intact.
    pub(super) fn snapshots(original: &[u8], current: &[u8], title: &str, sync: bool) -> Self {
        let pair = [
            Item {
                id: 1,
                data: original.into(),
            },
            Item {
                id: 2,
                data: current.into(),
            },
        ];
        let mut result = Self::new(pair, Mode::Words, sync);
        result.title = format!("{} — {title}", result.title);
        result
    }
}

#[derive(Default)]
pub(super) struct Shelf {
    pending_paste: Option<iced::widget::Id>,
    pending_load: Option<iced::widget::Id>,
    /// Selected left (`0`) and right (`1`) stable `Item.id` values (never row indices).
    selected: [Option<usize>; 2],
    /// When pinned, newly arriving items do not replace that side's selected ID.
    pinned: [bool; 2],
    active_side: usize,
    last_id: usize,
    error: String,
    pub sync: bool,
    scratch: manual::Scratch,
}

#[derive(Debug, Clone)]
pub enum Event {
    Manual(manual::Action),
    Paste,
    Pasted(iced::widget::Id, Option<String>),
    Load,
    FileLoaded(iced::widget::Id, Result<Option<Vec<u8>>, String>),
    Select(usize, usize),
    Pin(usize),
    RemoveItem(usize),
    Remove,
    Clear,
    Compare(Mode),
}

impl Shelf {
    pub fn restored(
        items: &[Item],
        saved_selected: [Option<usize>; 2],
        saved_counter: usize,
        sync: bool,
    ) -> Self {
        let has_id = |id: usize| items.iter().any(|item| item.id == id);
        let mut selected = [
            saved_selected[0].filter(|&id| has_id(id)),
            saved_selected[1].filter(|&id| has_id(id)),
        ];
        if selected[0].is_none() && selected[1].is_none() && !items.is_empty() {
            let first = items.first().map(|item| item.id);
            let second = items
                .last()
                .map(|item| item.id)
                .filter(|&id| Some(id) != first);
            selected = [first, second];
        }
        Self {
            selected,
            last_id: saved_counter.max(items.iter().map(|item| item.id).max().unwrap_or(0)),
            sync,
            ..Default::default()
        }
    }

    pub(super) fn clipboard_action(&self, items: &[Item], paste: bool) -> M {
        if self.scratch.visible {
            return M::Ignore;
        }
        if paste {
            return M::Comparer(Event::Paste);
        }
        let selected_id = self.selected[self.active_side].or(self.selected[1 - self.active_side]);
        selected_id
            .and_then(|id| items.iter().find(|item| item.id == id))
            .map_or(M::Ignore, |item| M::Copy(bytes::latin1(&item.data)))
    }

    fn pair(&self, items: &[Item]) -> Option<[Item; 2]> {
        let [Some(a_id), Some(b_id)] = self.selected else {
            return None;
        };
        if a_id == b_id {
            return None;
        }
        let left = items.iter().find(|item| item.id == a_id)?.clone();
        let right = items.iter().find(|item| item.id == b_id)?.clone();
        Some([left, right])
    }

    fn list(&self, items: &[Item], side: usize, zebra: bool) -> View<'_> {
        let mut list = column![].width(Fill);
        let mut columns = row![];
        for (caption, width) in [("#", 75), ("length", 75), ("data", 0)] {
            columns = columns
                .push(
                    container(label(caption))
                        .center_y(25)
                        .width(if width == 0 { Fill } else { width.into() })
                        .padding([0, 6]),
                )
                .push(vline());
        }
        for (i, item) in items.iter().enumerate() {
            let selected = self.selected[side] == Some(item.id);
            let taken = self.selected[1 - side] == Some(item.id);
            let color = if taken && !selected {
                Color::from_rgb8(168, 174, 184)
            } else {
                INK
            };
            let back = if selected {
                Color::from_rgb8(202, 218, 240)
            } else if !zebra || i % 2 == 0 {
                WHITE
            } else {
                BG
            };
            let mut preview: String = item
                .data
                .iter()
                .take(120)
                .map(|&b| {
                    if (32..=126).contains(&b) {
                        char::from(b)
                    } else {
                        '.'
                    }
                })
                .collect();
            if item.data.len() > 120 {
                preview.push_str(" ...");
            }
            let cell = |s: String, width| {
                container(label(s).tone(color).wrapping(text::Wrapping::None))
                    .padding([0, 6])
                    .width(width)
                    .center_y(21)
                    .clip(true)
            };
            let cells = row![
                cell(item.id.to_string(), 76.into()),
                cell(item.data.len().to_string(), 76.into()),
                cell(preview, Fill)
            ];
            let remove_row = control(
                container(label("×").size(12).tone(Color::from_rgb8(135, 140, 150)))
                    .center_x(20)
                    .center_y(21),
                M::Comparer(Event::RemoveItem(item.id)),
                back,
            )
            .padding(0);
            list = list.push(
                row![
                    control(cells, M::Comparer(Event::Select(side, item.id)), back)
                        .width(Fill)
                        .padding(0),
                    remove_row
                ]
                .width(Fill),
            );
        }
        let table = column![
            paper(columns.height(25), HEAD).width(Fill),
            hline(),
            scrollable(list).height(Fill).id(list_id(side))
        ];
        let pin_label = if self.pinned[side] { "Pinned" } else { "Pin" };
        let header = row![
            label(format!("Select item {}:", side + 1)),
            space().width(Fill),
            control(
                label(pin_label)
                    .size(11)
                    .tone(if self.pinned[side] { ACCENT } else { INK }),
                M::Comparer(Event::Pin(side)),
                if self.pinned[side] { SELECTED } else { CLEAR },
            )
            .padding([1, 6]),
        ]
        .align_y(iced::Center);
        column![
            header,
            paper(paper(table, WHITE).height(Fill).width(Fill), LINE).padding(1)
        ]
        .spacing(6)
        .height(Fill)
        .into()
    }
}
fn list_id(side: usize) -> &'static str {
    if side == 0 { "compare-a" } else { "compare-b" }
}

impl App {
    fn sync_comparer_project(&mut self) {
        self.project.comparer_selected = self.comparer.selected;
        self.project.comparer_counter = self.comparer.last_id;
    }

    pub(super) fn add_comparison_item(&mut self, data: Vec<u8>, side: Option<usize>) -> Task<M> {
        let shelf = &mut self.comparer;
        shelf.scratch.visible = false;
        shelf.last_id = shelf.last_id.saturating_add(1);
        let new_id = shelf.last_id;
        shelf.error.clear();
        self.project.comparer_items.push(Item {
            id: new_id,
            data: data.into(),
        });
        let target_side = match side {
            Some(explicit) if explicit < 2 => {
                shelf.active_side = explicit;
                shelf.selected[explicit] = Some(new_id);
                Some(explicit)
            }
            _ => {
                if shelf.selected[0].is_none() && !shelf.pinned[0] {
                    shelf.active_side = 0;
                    shelf.selected[0] = Some(new_id);
                    Some(0)
                } else if shelf.selected[1].is_none() && !shelf.pinned[1] {
                    shelf.active_side = 1;
                    shelf.selected[1] = Some(new_id);
                    Some(1)
                } else if !shelf.pinned[1] && shelf.selected[0] != Some(new_id) {
                    shelf.active_side = 1;
                    shelf.selected[1] = Some(new_id);
                    Some(1)
                } else if !shelf.pinned[0] && shelf.selected[1] != Some(new_id) {
                    shelf.active_side = 0;
                    shelf.selected[0] = Some(new_id);
                    Some(0)
                } else {
                    None
                }
            }
        };
        self.sync_comparer_project();
        self.mark_dirty();
        match target_side {
            Some(s) => operation::snap_to_end(list_id(s)),
            None => Task::none(),
        }
    }

    pub(super) fn load_file_with(
        &mut self,
        select: impl std::future::Future<Output = Option<std::path::PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let request = iced::widget::Id::unique();
        self.comparer.pending_load = Some(request.clone());
        Task::perform(
            async move {
                let Some(path) = select.await else {
                    return Ok(None);
                };
                match crate::workers::run(move || {
                    kibo::read_local(&path).map_err(|e| format!("Could not load file. {e}"))
                })
                .await
                {
                    Ok(Ok(data)) => Ok(Some(data)),
                    Ok(Err(err)) => Err(err),
                    Err(err) => Err(format!("Could not load file. {err}")),
                }
            },
            move |result| M::Comparer(Event::FileLoaded(request.clone(), result)),
        )
    }

    pub(super) fn comparer_event(&mut self, event: Event) -> Task<M> {
        use Event::*;
        let shelf = &mut self.comparer;
        if !matches!(event, Pasted(..) | FileLoaded(..)) {
            shelf.error.clear();
        }
        match event {
            Manual(action) => {
                if matches!(action, manual::Action::Show(true)) {
                    shelf.pending_paste = None;
                    shelf.pending_load = None;
                }
                return shelf.scratch.update(action);
            }
            Paste => {
                let request = iced::widget::Id::unique();
                shelf.pending_paste = Some(request.clone());
                return iced::clipboard::read()
                    .map(move |data| M::Comparer(Pasted(request.clone(), data)));
            }
            Pasted(request, value) => {
                if shelf.pending_paste.as_ref() != Some(&request) {
                    return Task::none();
                }
                shelf.pending_paste = None;
                if self.tab == crate::Tab::Comparer
                    && self.popup.is_none()
                    && !shelf.scratch.visible
                {
                    if let Some(text) = value.filter(|s| !s.is_empty()) {
                        return self.add_comparison_item(bytes::bytes(&text), None);
                    }
                    shelf.error = "The clipboard contains no text.".into();
                }
            }
            Load => {
                return self.load_file_with(async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Load file")
                        .pick_file()
                        .await
                        .map(|f| f.path().to_owned())
                });
            }
            FileLoaded(request, result) => {
                if shelf.pending_load.as_ref() != Some(&request) {
                    return Task::none();
                }
                shelf.pending_load = None;
                match result {
                    Ok(Some(data)) => return self.add_comparison_item(data, None),
                    Ok(None) => {}
                    Err(err) => shelf.error = err,
                }
            }
            Select(side, item_id) if side < 2 => {
                if self
                    .project
                    .comparer_items
                    .iter()
                    .any(|item| item.id == item_id)
                {
                    shelf.active_side = side;
                    shelf.selected[side] = Some(item_id);
                    self.sync_comparer_project();
                }
            }
            Select(_, _) => {}
            Pin(side) if side < 2 => {
                shelf.pinned[side] = !shelf.pinned[side];
            }
            Pin(_) => {}
            RemoveItem(item_id) => {
                let before = self.project.comparer_items.len();
                self.project
                    .comparer_items
                    .retain(|item| item.id != item_id);
                for side in 0..2 {
                    if shelf.selected[side] == Some(item_id) {
                        shelf.selected[side] = None;
                        shelf.pinned[side] = false;
                    }
                }
                let changed = before != self.project.comparer_items.len();
                self.sync_comparer_project();
                self.mark_dirty_if(changed);
            }
            Remove | Clear => {
                let before = self.project.comparer_items.len();
                if matches!(event, Clear) {
                    shelf.pending_paste = None;
                    shelf.pending_load = None;
                    self.project.comparer_items.clear();
                    shelf.selected = [None; 2];
                    shelf.pinned = [false; 2];
                } else {
                    let removed = shelf.selected;
                    self.project
                        .comparer_items
                        .retain(|item| !removed.contains(&Some(item.id)));
                    shelf.selected = [None; 2];
                    shelf.pinned = [false; 2];
                }
                let changed = before != self.project.comparer_items.len();
                self.sync_comparer_project();
                self.mark_dirty_if(changed);
            }
            Compare(mode) => {
                let Some(pair) = shelf.pair(&self.project.comparer_items) else {
                    return Task::none();
                };
                let comparison = Comparison::new(pair, mode, shelf.sync);
                return self.open_comparison(comparison);
            }
        }
        Task::none()
    }

    pub(super) fn open_comparison(&mut self, comparison: Comparison) -> Task<M> {
        let (id, task) = window::open(window::Settings {
            size: iced::Size::new(1100., 720.),
            min_size: Some(iced::Size::new(690., 420.)),
            position: window::Position::Centered,
            icon: super::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.comparisons.insert(id, comparison);
        task.map(|_| M::Ignore)
    }

    pub(super) fn comparer_view(&self) -> View<'_> {
        let shelf = &self.comparer;
        if shelf.scratch.visible {
            return shelf.scratch.view();
        }
        let items = &self.project.comparer_items;
        let action = |text: &'static str, event: Event, active: bool| {
            let caption = if matches!(event, Event::Compare(_)) {
                bold(text)
            } else {
                label(text)
            };
            let caption = caption.tone(if active {
                INK
            } else {
                Color::from_rgb8(150, 150, 150)
            });
            control(
                container(caption).center_x(95).center_y(24),
                M::Ignore,
                HEAD,
            )
            .on_press_maybe(active.then_some(M::Comparer(event)))
            .padding(0)
        };
        let ready = shelf.pair(items).is_some();
        let buttons = column![
            space().height(17),
            action("Paste", Event::Paste, true),
            action("Load", Event::Load, true),
            action(
                "Remove",
                Event::Remove,
                shelf.selected.iter().any(Option::is_some)
            ),
            action("Clear", Event::Clear, !items.is_empty()),
            action(
                "Text input",
                Event::Manual(manual::Action::Show(true)),
                true
            ),
            space().height(Fill),
            container(label("Compare ...")).padding([0, 10]),
            action("Words", Event::Compare(Mode::Words), ready),
            action("Bytes", Event::Compare(Mode::Bytes), ready)
        ]
        .spacing(5);
        let zebra = self.settings.store.current.zebra;
        let lists = column![shelf.list(items, 0, zebra), shelf.list(items, 1, zebra)]
            .spacing(15)
            .width(Fill)
            .height(Fill);
        let mut top=column![
            row![title("Comparer").size(18),space().width(Fill),tooltip(glyph("\u{e897}","?",20.),paper(label("Select a different item in each list, then choose Words or Bytes."),HEAD).padding(6),tooltip::Position::Left)],
            label("Compare two pieces of data word by word or byte by byte. Load or paste data here, or send it from another tool, then pick the comparison to run.")
        ].spacing(8);
        if !shelf.error.is_empty() {
            top = top.push(label(&shelf.error).tone(SEVERITIES[0]));
        }
        paper(
            column![top, row![lists, buttons].spacing(5).height(Fill)].spacing(15),
            BG,
        )
        .padding(10)
        .height(Fill)
        .width(Fill)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clear_discards_queued_paste_without_blocking_the_next_paste() {
        use iced::futures::StreamExt;
        use iced_runtime::{Action, clipboard};

        let mut app = App::default();
        app.go(crate::Tab::Comparer, 0);
        let _ = app.add_comparison_item(b"old".to_vec(), None);
        for clear in [true, false] {
            let task = app.update(M::Comparer(Event::Paste));
            let mut stream = iced_runtime::task::into_stream(task).unwrap();
            let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) =
                stream.next().await
            else {
                panic!("expected clipboard read");
            };
            if clear {
                let _ = app.update(M::Comparer(Event::Clear));
            }
            channel.send(Some("café\0".into())).unwrap();
            let Some(Action::Output(message)) = stream.next().await else {
                panic!("expected clipboard reply");
            };
            let _ = app.update(message);
            if clear {
                assert!(app.project.comparer_items.is_empty());
            } else {
                assert_eq!(app.project.comparer_items.len(), 1);
                assert_eq!(app.project.comparer_items[0].data.as_ref(), b"caf\xe9\0");
            }
        }
    }

    #[test]
    fn comparison_results_outlive_items_and_have_independent_windows() {
        let mut app = App::default();
        let _ = app.add_comparison_item(b"one word".to_vec(), None);
        let _ = app.add_comparison_item(b"two words".to_vec(), None);
        assert_eq!(app.comparer.selected, [Some(1), Some(2)]);
        let _ = app.comparer_event(Event::Select(1, 1));
        let _ = app.comparer_event(Event::Compare(Mode::Words));
        assert!(app.comparisons.is_empty());
        let _ = app.comparer_event(Event::Select(1, 2));
        for mode in [Mode::Words, Mode::Bytes] {
            let _ = app.comparer_event(Event::Compare(mode));
        }
        assert_eq!(app.comparisons.len(), 2);
        let _ = app.comparer_event(Event::Remove);
        assert!(app.project.comparer_items.is_empty());
        let first = *app.comparisons.keys().next().unwrap();
        let _ = app.update(M::Resized(first, iced::Size::new(999., 777.)));
        assert_eq!(app.width, 1280.);
        assert!(app.comparisons[&first].title.contains("#1 and #2"));
        drop(app.window_view(first));
        let _ = app.update(M::Close(first));
        assert_eq!(app.comparisons.len(), 1);
        let _ = app.add_comparison_item(vec![0], None);
        assert_eq!(app.project.comparer_items[0].id, 3);
    }

    #[test]
    fn multiple_comparison_windows_keep_independent_state_and_clipboard_works() {
        let mut app = App::default();
        let _ = app.add_comparison_item(b"alpha one\nbeta".to_vec(), None);
        let _ = app.add_comparison_item(b"alpha two\nbeta".to_vec(), None);
        let _ = app.add_comparison_item(b"gamma three".to_vec(), None);
        // First item goes to side 0, later arrivals update side 1 (legacy ComparerTool.select).
        assert_eq!(app.comparer.selected, [Some(1), Some(3)]);

        // Clipboard action copies active selected item and ignores while manual scratch is open.
        assert!(matches!(
            app.comparer.clipboard_action(&app.project.comparer_items, false),
            M::Copy(ref text) if text == "gamma three"
        ));
        assert!(matches!(
            app.comparer
                .clipboard_action(&app.project.comparer_items, true),
            M::Comparer(Event::Paste)
        ));
        let _ = app.comparer_event(Event::Manual(manual::Action::Show(true)));
        assert!(matches!(
            app.comparer
                .clipboard_action(&app.project.comparer_items, false),
            M::Ignore
        ));
        let _ = app.comparer_event(Event::Manual(manual::Action::Show(false)));

        // Open two independent comparison windows for different pairs by stable Item.id.
        let _ = app.comparer_event(Event::Select(1, 2));
        let _ = app.comparer_event(Event::Compare(Mode::Words));
        let _ = app.comparer_event(Event::Select(1, 3));
        let _ = app.comparer_event(Event::Compare(Mode::Bytes));
        assert_eq!(app.comparisons.len(), 2);

        let ids: Vec<window::Id> = app.comparisons.keys().copied().collect();
        let (first, second) = (ids[0], ids[1]);
        let _ = app.update(M::Comparison(first, WindowEvent::Hex(0, true)));
        let _ = app.update(M::Comparison(first, WindowEvent::Select(0, Some(0..5))));
        let _ = app.update(M::Comparison(first, WindowEvent::Sync(true)));
        let _ = app.update(M::Comparison(first, WindowEvent::Scroll(0, 72.)));

        // Second window must stay untouched by changes in the first window.
        assert_eq!(
            app.comparisons[&first].selected_text(0).as_deref(),
            Some("61 6c 70 68 61")
        );
        assert_eq!(app.comparisons[&second].selected_text(0), None);
        assert_eq!(app.comparisons[&second].copy_text(0), "alpha one\nbeta");

        // Clearing shelf items does not mutate or close open comparison windows.
        let _ = app.comparer_event(Event::Clear);
        assert!(app.project.comparer_items.is_empty());
        assert_eq!(app.comparer.selected, [None, None]);
        assert_eq!(app.comparisons.len(), 2);
        drop(app.window_view(first));
        drop(app.window_view(second));
    }

    #[tokio::test]
    async fn stable_id_selection_pin_remove_and_worker_file_load_roundtrip() {
        use iced::futures::StreamExt;
        use iced_runtime::Action;

        let mut app = App::default();
        let _ = app.add_comparison_item(b"item-zero".to_vec(), None); // id=1
        let _ = app.add_comparison_item(vec![0x00, 0xff, 0x80, 0x41], None); // id=2 (non-UTF-8 binary)
        let _ = app.add_comparison_item(b"item-right".to_vec(), None); // id=3

        // Select id=2 on left and id=3 on right, then pin both sides.
        let _ = app.comparer_event(Event::Select(0, 2));
        let _ = app.comparer_event(Event::Select(1, 3));
        let _ = app.comparer_event(Event::Pin(0));
        let _ = app.comparer_event(Event::Pin(1));
        assert_eq!(app.comparer.selected, [Some(2), Some(3)]);

        // Adding a new item (id=4) while both sides are pinned preserves left=2, right=3.
        let _ = app.add_comparison_item(b"item-fourth".to_vec(), None);
        assert_eq!(app.comparer.selected, [Some(2), Some(3)]);

        // Removing unselected item id=1 BEFORE selected items never shifts selection!
        let _ = app.comparer_event(Event::RemoveItem(1));
        assert_eq!(app.comparer.selected, [Some(2), Some(3)]);
        let pair = app.comparer.pair(&app.project.comparer_items).unwrap();
        assert_eq!(pair[0].id, 2);
        assert_eq!(pair[0].data.as_ref(), &[0x00, 0xff, 0x80, 0x41]);
        assert_eq!(pair[1].id, 3);
        assert_eq!(pair[1].data.as_ref(), b"item-right");

        // Save and reopen .osrust: exact binary bytes, IDs, counter, and selected pair survive!
        let dir = tempfile::tempdir().unwrap();
        let proj_path = dir.path().join("comparer_state.osrust");
        app.project.save(&proj_path).unwrap();
        let loaded = kibo::Project::load(&proj_path).unwrap();
        let mut reopened = App::default();
        reopened.replace(loaded, "comparer_state".into());
        assert_eq!(reopened.comparer.selected, [Some(2), Some(3)]);
        assert_eq!(reopened.comparer.last_id, 4);
        let restored_pair = reopened
            .comparer
            .pair(&reopened.project.comparer_items)
            .unwrap();
        assert_eq!(restored_pair[0].id, 2);
        assert_eq!(restored_pair[0].data.as_ref(), &[0x00, 0xff, 0x80, 0x41]);
        assert_eq!(restored_pair[1].id, 3);

        // Removing selected left item (id=2) clears only left side while keeping right side (id=3).
        let _ = reopened.comparer_event(Event::RemoveItem(2));
        assert_eq!(reopened.comparer.selected, [None, Some(3)]);
        assert!(
            reopened
                .comparer
                .pair(&reopened.project.comparer_items)
                .is_none()
        );

        // Async worker file load: cancelled dialog (None) through full load_file_with pipeline.
        let cancel_task = reopened.load_file_with(std::future::ready(None));
        let mut cancel_stream = iced_runtime::task::into_stream(cancel_task).unwrap();
        let Some(Action::Output(cancel_msg)) = cancel_stream.next().await else {
            panic!("expected FileLoaded(Ok(None)) on cancelled dialog");
        };
        let _ = reopened.update(cancel_msg);
        assert!(reopened.comparer.pending_load.is_none());
        assert!(reopened.comparer.error.is_empty());
        assert_eq!(reopened.project.comparer_items.len(), 2);

        // Async worker file load: real binary file loads end-to-end through load_file_with + crate::workers::run.
        let bin_path = dir.path().join("sample.bin");
        let raw_bin = vec![0xde, 0xad, 0xbe, 0xef, 0x00, b'O', b'K'];
        std::fs::write(&bin_path, &raw_bin).unwrap();
        let task = reopened.load_file_with(std::future::ready(Some(bin_path)));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Output(msg)) = stream.next().await else {
            panic!("expected worker FileLoaded message");
        };
        let _ = reopened.update(msg);
        let added = reopened.project.comparer_items.last().unwrap();
        assert_eq!(added.id, 5);
        assert_eq!(added.data.as_ref(), raw_bin.as_slice());
        assert_eq!(reopened.comparer.selected, [Some(5), Some(3)]);

        // Missing file reports an error cleanly without modifying items or selection.
        let missing_path = dir.path().join("does-not-exist.bin");
        let err_task = reopened.load_file_with(std::future::ready(Some(missing_path)));
        let mut err_stream = iced_runtime::task::into_stream(err_task).unwrap();
        let Some(Action::Output(err_msg)) = err_stream.next().await else {
            panic!("expected worker error FileLoaded message");
        };
        let _ = reopened.update(err_msg);
        assert!(reopened.comparer.error.contains("Could not load file"));
        assert_eq!(reopened.project.comparer_items.len(), 3);

        // Overlapping load supersedes an earlier in-flight load cleanly.
        let older_path = dir.path().join("older.bin");
        let newer_path = dir.path().join("newer.bin");
        std::fs::write(&older_path, b"older-data").unwrap();
        std::fs::write(&newer_path, b"newer-data").unwrap();
        let older_task = reopened.load_file_with(std::future::ready(Some(older_path)));
        let newer_task = reopened.load_file_with(std::future::ready(Some(newer_path)));
        let mut older_stream = iced_runtime::task::into_stream(older_task).unwrap();
        let mut newer_stream = iced_runtime::task::into_stream(newer_task).unwrap();
        let Some(Action::Output(older_msg)) = older_stream.next().await else {
            panic!("expected older FileLoaded");
        };
        let Some(Action::Output(newer_msg)) = newer_stream.next().await else {
            panic!("expected newer FileLoaded");
        };
        let _ = reopened.update(older_msg); // stale -> must be ignored
        assert_eq!(reopened.project.comparer_items.len(), 3);
        let _ = reopened.update(newer_msg); // active -> applied
        assert_eq!(reopened.project.comparer_items.len(), 4);
        assert_eq!(
            reopened
                .project
                .comparer_items
                .last()
                .unwrap()
                .data
                .as_ref(),
            b"newer-data"
        );

        // Stale load result arriving after Clear is cleanly discarded.
        let stale_path = dir.path().join("stale.bin");
        std::fs::write(&stale_path, b"stale").unwrap();
        let stale_task = reopened.load_file_with(std::future::ready(Some(stale_path)));
        let _ = reopened.comparer_event(Event::Clear);
        let mut stale_stream = iced_runtime::task::into_stream(stale_task).unwrap();
        let Some(Action::Output(stale_msg)) = stale_stream.next().await else {
            panic!("expected stale FileLoaded");
        };
        let _ = reopened.update(stale_msg);
        assert!(reopened.project.comparer_items.is_empty());
        assert_eq!(reopened.comparer.last_id, 6);
    }
}
