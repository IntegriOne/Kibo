//! Independent request and response views over a saved exchange.
mod charset;
mod document;
mod render;
pub(crate) use charset::{BodyCharset, CharsetMode};
mod parts;
mod selection;
mod views;
pub(crate) use document::{
    NAME, Syntax, VALUE, entity_charset, header_prefix_len, pretty, repeater_ink, sections,
    standard_ink,
};
pub(crate) use render::render_html;
pub(crate) use selection::draw_decoded;
pub(crate) use views::{EditorViews, ViewChange};
#[cfg(test)]
mod tests;
use super::{Message as M, Popup, View, traffic, widgets::*};
use document::Document;
pub(crate) use document::Matches;
use iced::{
    Center, Color, Fill, Font, Length, Task,
    widget::{column, *},
};
use kibo::websocket::PayloadEncoding;
use std::ops::Range;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

struct PendingLayout {
    token: u64,
    // Only the pane owns this value. Dropping it also cancels work already
    // running in the CPU pool, which Iced's task handle cannot interrupt.
    columns: Arc<AtomicUsize>,
    _task: iced::task::Handle,
}

// Iced can clone messages. Transfer the document only once.
#[derive(Clone)]
pub(crate) struct Prepared(Arc<Mutex<Option<Document>>>);

impl Prepared {
    async fn render(
        pane: Weak<AtomicUsize>,
        build: impl FnOnce() -> (Document, Option<Syntax>) + Send + 'static,
    ) -> Result<Option<(usize, Self)>, &'static str> {
        enum Pass {
            Done(Option<(usize, Prepared)>),
            Split(Arc<Document>, Syntax, Vec<(Range<usize>, usize)>),
        }

        let initial = pane.clone();
        let pass = crate::workers::run(move || {
            if initial.strong_count() == 0 {
                return Pass::Done(None);
            }
            let (document, syntax) = build();
            if let Some(syntax) = syntax {
                let pool = crate::workers::diagnostics();
                // We are on a worker, so busy == 0 means the pool snapshot
                // was unavailable. Stay serial in that case or under load.
                if pool.busy != 0 && pool.queue_depth == 0 && initial.strong_count() != 0 {
                    // This worker will be free again before the chunks are queued.
                    let available = pool.max.saturating_sub(pool.busy - 1).min(4);
                    let chunks = syntax.chunks(&document.text, available);
                    if !chunks.is_empty() {
                        return Pass::Split(Arc::new(document), syntax, chunks);
                    }
                }
            }
            Pass::Done(Self::layout(document, syntax, &initial))
        })
        .await?;
        let (document, syntax, chunks) = match pass {
            Pass::Done(result) => return Ok(result),
            Pass::Split(document, syntax, chunks) => (document, syntax, chunks),
        };

        // Await outside the CPU pool. No worker waits for another worker.
        let jobs = chunks.into_iter().map(|(range, first_line)| {
            let document = Arc::clone(&document);
            let pane = pane.clone();
            crate::workers::run(move || {
                let start = range.start;
                syntax.highlight_lines(&document.text[range], start, first_line, || {
                    pane.strong_count() == 0
                })
            })
        });
        let batches = iced::futures::future::try_join_all(jobs).await?;
        if pane.strong_count() == 0 {
            return Ok(None);
        }
        // try_join_all preserves source order, including when later chunks finish first.
        let mut document = Arc::try_unwrap(document).map_err(|_| "preview still in use")?;
        crate::workers::run(move || {
            if pane.strong_count() == 0 {
                return None;
            }
            document.colors.reserve(batches.iter().map(Vec::len).sum());
            for batch in batches {
                document.colors.extend(batch);
            }
            Self::layout(document, None, &pane)
        })
        .await
    }

    fn layout(
        mut document: Document,
        syntax: Option<Syntax>,
        pane: &Weak<AtomicUsize>,
    ) -> Option<(usize, Self)> {
        document.highlight(syntax, || pane.strong_count() == 0);
        // Width is independent of other state. A resize after this load is
        // still handled when the UI accepts the completed layout.
        let columns = pane.upgrade()?.load(Ordering::Relaxed);
        document.reflow(columns);
        Some((columns, Self(Arc::new(Mutex::new(Some(document))))))
    }
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Prepared")
    }
}

// Keep only the visible rows and a small margin in the widget tree.
const OVERSCAN: usize = 12;

// The editable surface, line numbers and read-only selection share these metrics.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum EditorStyle {
    #[default]
    Standard,
    Repeater,
}

impl EditorStyle {
    pub(crate) fn font(self) -> Font {
        if cfg!(windows) && self == Self::Repeater {
            Font::with_name("Consolas")
        } else {
            Font::MONOSPACE
        }
    }

    pub(crate) fn line_height(self, size: f32) -> f32 {
        (size * if self == Self::Repeater { 1.36 } else { 1.22 }).round()
    }

    pub(crate) fn number_size(self, size: f32) -> f32 {
        if self == Self::Repeater {
            (size - 2.).max(10.)
        } else {
            size
        }
    }

    pub(crate) fn gutter(self, highest: usize, size: u8) -> f32 {
        gutter_width(highest, size) + if self == Self::Repeater { 6. } else { 0. }
    }

    pub(crate) fn gap(self) -> f32 {
        if self == Self::Repeater { 8. } else { 5. }
    }
}

pub(crate) fn gutter_width(highest: usize, font_size: u8) -> f32 {
    let digits = highest.max(10).ilog10() + 1;
    digits as f32 * (font_size as f32 * 0.6).round() + 7.
}
pub(crate) const MATCH: Color = Color::from_rgb8(255, 238, 121);
pub(crate) const ACTIVE: Color = Color::from_rgb8(255, 177, 64);

impl Matches {
    /// Byte offsets used by both the highlight overlay and Iced selections.
    pub(crate) fn index_editor(&self, editor: &text_editor::Content, starts: &mut Vec<usize>) {
        starts.clear();
        if self.ranges.is_empty() {
            return;
        }
        let mut offset = 0;
        for line in editor.lines() {
            starts.push(offset);
            // Iced supplies LF for interior lines without an explicit ending.
            offset += line.text.len() + line.ending.as_str().len().max(1);
        }
    }

    pub(crate) fn select_in_editor(
        &mut self,
        editor: &mut text_editor::Content,
        starts: &[usize],
        forward: bool,
    ) -> Option<usize> {
        let start = self.step(forward)?;
        let end = self.ranges.get(self.active?)?.end;
        let position = |at| {
            let line = starts
                .partition_point(|&offset| offset <= at)
                .saturating_sub(1);
            let column = editor
                .line(line)
                .map_or(0, |row| (at - starts[line]).min(row.text.len()));
            text_editor::Position { line, column }
        };
        editor.move_to(text_editor::Cursor {
            position: position(end),
            selection: Some(position(start)),
        });
        Some(start)
    }

    /// Resume navigation at the editor's existing selection after switching
    /// messages. Do not move the caret or select a partial match.
    pub(crate) fn resume_selection(&mut self, editor: &text_editor::Content, starts: &[usize]) {
        let cursor = editor.cursor();
        let Some(anchor) = cursor.selection else {
            return;
        };
        let offset = |p: text_editor::Position| starts.get(p.line).map(|start| start + p.column);
        let (Some(a), Some(b)) = (offset(anchor), offset(cursor.position)) else {
            return;
        };
        if a != b {
            self.active = self
                .ranges
                .binary_search_by_key(&a.min(b), |r| r.start)
                .ok()
                .filter(|&index| self.ranges[index].end == a.max(b));
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Mode {
    #[default]
    Pretty,
    Raw,
    Hex,
    Render,
    Headers,
    Query,
    Body,
    Cookies,
    Attributes,
}

#[cfg(test)]
pub(crate) fn frame_preview(data: &str, mode: Mode) -> (String, bool) {
    let doc = Document::build(
        data,
        &Options {
            mode,
            ..Default::default()
        },
        Some(PayloadEncoding::Utf8),
    );
    (doc.text, doc.truncated)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Layout {
    #[default]
    Columns,
    Stacked,
    Single(bool),
}

impl Layout {
    pub(super) fn picker(self) -> View<'static> {
        let mut buttons = row![];
        for (choice, name) in [
            (Self::Columns, "Side by side"),
            (Self::Stacked, "Stacked"),
            (Self::Single(false), "One at a time"),
        ] {
            let active = self == choice
                || (matches!(self, Self::Single(_)) && matches!(choice, Self::Single(_)));
            let color = if active { WHITE } else { INK };
            let icon: View = match choice {
                Self::Columns => row![bar(color, 4, 9), bar(color, 4, 9)].spacing(2).into(),
                Self::Stacked => column![bar(color, 10, 4), bar(color, 10, 4)]
                    .spacing(2)
                    .into(),
                Self::Single(_) => bar(color, 10, 9),
            };
            let button = control(
                container(icon).center_x(26).center_y(20),
                M::Traffic(traffic::Event::Layout(choice)),
                if active { ACCENT } else { LINE },
            )
            .padding(0);
            buttons = buttons.push(tooltip(
                button,
                paper(label(name), HEAD).padding(5),
                tooltip::Position::Bottom,
            ));
        }
        buttons.into()
    }
}

#[derive(Default, Clone)]
pub(super) struct Options {
    pub(super) body_charset: BodyCharset,
    pub(super) mode: Mode,
    pub(super) body_only: bool,
    pub(super) no_wrap: bool,
    pub(super) endings: bool,
    pub(super) case_sensitive: bool,
    pub(super) regex: bool,
}

#[derive(Debug, Clone)]
pub enum Action {
    Activate,
    FocusSearch,
    SelectAll,
    Select(Range<usize>),
    Mode(Mode),
    BodyOnly,
    RevealHeaders,
    Wrap,
    Endings,
    Case,
    Regex,
    Find(String),
    Next(bool),
    Page(usize),
    Scroll { first: usize, rows: usize, x: f32 },
}

// History indices, archive copies and Repeater revisions can all have the
// same numeric value. Keep their selections and rendered documents separate.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum HttpSource {
    History,
    Intercept,
    Organizer,
    Repeater,
}

#[derive(Clone, Copy, PartialEq)]
enum Source {
    Http(HttpSource, PayloadEncoding),
    Frame(kibo::websocket::FrameIndex, PayloadEncoding),
    FrameCopy(PayloadEncoding),
}

impl Default for Source {
    fn default() -> Self {
        Self::Http(HttpSource::History, PayloadEncoding::Utf8)
    }
}

impl Source {
    fn is_frame(self) -> bool {
        matches!(self, Self::Frame(..) | Self::FrameCopy(_))
    }

    fn frame_menu(self) -> Option<Popup> {
        match self {
            Self::Frame(key, _) => Some(Popup::Editor(crate::edit_menu::Menu::Frame(key))),
            Self::FrameCopy(_) => Some(Popup::Intercept(traffic::intercept::Menu::More)),
            _ => None,
        }
    }
}

#[derive(Default)]
pub struct Pane {
    pub(crate) style: EditorStyle,
    pending: Option<PendingLayout>,
    detached_ids: Option<[Id; 2]>,
    tabs_only: bool,
    all_selected: bool,
    selected_text: Option<Range<usize>>,
    reveal_headers: bool,
    prefs: super::settings::Preferences,
    side: usize,
    entry: Option<usize>,
    source: Source,
    rebuild: bool,
    pub(super) options: Options,
    document: Document,
    columns: usize,
    table_width: f32,
    table_x: f32,
    pub(super) query: String,
    pub(super) matches: Matches,
    first: usize,
    visible_rows: usize,
}

impl Action {
    pub fn changes_layout(&self) -> bool {
        matches!(
            self,
            Self::Mode(_) | Self::Wrap | Self::Endings | Self::BodyOnly | Self::RevealHeaders
        )
    }
}

pub(super) fn scroll_id(response: bool) -> &'static str {
    if response {
        "response-body"
    } else {
        "request-body"
    }
}

pub(crate) fn mode_tabs(
    selected: Mode,
    modes: Vec<Mode>,
    width: f32,
    short: bool,
    padding: u16,
    select: impl Fn(Mode) -> M + Copy + 'static,
) -> Row<'static, M> {
    let mut tabs = row![].align_y(Center).width(Fill);
    let needed: f32 = modes
        .iter()
        .map(|mode| mode.label().len() as f32 * 7.5 + 2. * f32::from(padding))
        .sum();
    if needed > width {
        return tabs
            .push(
                pick_list(modes, Some(selected), select)
                    .text_size(13)
                    .padding(4),
            )
            .push(space().width(Fill));
    }
    for mode in modes {
        let caption = container(label(mode.label()))
            .center_y(if short { 24 } else { 33 })
            .padding([0, padding]);
        let item = column![
            caption,
            bar(if selected == mode { ACCENT } else { CLEAR }, Fill, 3)
        ]
        .width(Length::Shrink);
        tabs = tabs.push(control(item, select(mode), CLEAR).padding(0));
    }
    tabs.push(space().width(Fill))
}

pub(crate) fn wrap_toggle(no_wrap: bool, toggle: M) -> View<'static> {
    action("\u{e751}", "↵", "Word wrap", toggle, !no_wrap)
}

pub(crate) fn endings_toggle(endings: bool, toggle: M) -> View<'static> {
    action("", r"\n", "Show line endings", toggle, endings)
}

pub(crate) fn view_settings() -> View<'static> {
    action(
        "\u{ed1a}",
        "◌",
        "Message editor view settings",
        crate::settings::Page::Editor.open(),
        false,
    )
}

pub(crate) fn search_preferences(prefs: &crate::settings::Preferences) -> View<'static> {
    use crate::settings::{Change, Event};
    let check = |name: &'static str, value, change: fn(bool) -> Change| {
        checkbox(value)
            .label(name)
            .text_size(14)
            .on_toggle(move |on| M::Settings(Event::Change(change(on))))
    };
    column![
        check("Case sensitive", prefs.case_sensitive, Change::Case),
        check("Regular expression", prefs.regex, Change::Regex),
        check(
            "Auto-scroll to match when text changes",
            prefs.auto_scroll,
            Change::AutoScroll
        ),
    ]
    .spacing(9)
    .into()
}

fn action(
    glyph_code: &'static str,
    alt: &'static str,
    help: &'static str,
    msg: M,
    active: bool,
) -> View<'static> {
    let icon = if glyph_code.is_empty() {
        label(alt)
    } else {
        glyph(glyph_code, alt, 15.)
    };
    let icon = icon.tone(if active { WHITE } else { INK });
    tooltip(
        control(
            container(icon).center(21),
            msg,
            if active { ACCENT } else { CLEAR },
        )
        .padding(0),
        paper(label(help), HEAD).padding(5),
        tooltip::Position::Bottom,
    )
    .delay(iced::time::Duration::from_millis(450))
    .into()
}

pub(crate) struct SearchBar<'a> {
    pub query: &'a str,
    pub hits: &'a Matches,
    pub id: Id,
    pub custom: bool,
    pub settings: M,
}

impl<'a> SearchBar<'a> {
    pub fn view(self, width: f32, short: bool, send: impl Fn(Action) -> M + Copy + 'a) -> View<'a> {
        let compact = width < 385.;
        let hits = self.hits;
        let n = hits.ranges.len();
        let count = if hits.invalid {
            "Invalid regex".to_owned()
        } else if let Some(i) = hits.active {
            format!("{} / {n}", i + 1)
        } else {
            format!(
                "{n}{} {}",
                if hits.capped { "+" } else { "" },
                if n == 1 { "highlight" } else { "highlights" }
            )
        };
        let mut footer = row![].align_y(Center).spacing(if compact { 4 } else { 8 });
        if width >= 320. {
            footer = footer.push(action(
                "\u{e897}",
                "?",
                "About message search",
                self.settings.clone(),
                false,
            ));
        }
        footer = footer
            .push(action(
                "\u{e713}",
                "⚙",
                "Search settings",
                self.settings,
                self.custom,
            ))
            .push(action(
                "\u{e72b}",
                "←",
                "Previous result",
                send(Action::Next(false)),
                false,
            ))
            .push(action(
                "\u{e72a}",
                "→",
                "Next result",
                send(Action::Next(true)),
                false,
            ))
            .push(
                field("Search", self.query, move |s| send(Action::Find(s)))
                    .id(self.id)
                    .on_submit(send(Action::Next(true))),
            )
            .push(
                label(count)
                    .size(if compact { 11 } else { 13 })
                    .wrapping(text::Wrapping::None),
            );
        container(footer)
            .center_y(if short { 31 } else { 47 })
            .padding([0, 7])
            .into()
    }
}

impl Pane {
    pub(crate) fn tabbed() -> Self {
        Self {
            tabs_only: true,
            ..Self::detached()
        }
    }
    pub(crate) fn detached() -> Self {
        Self {
            detached_ids: Some([Id::unique(), Id::unique()]),
            ..Default::default()
        }
    }
    pub(crate) fn body_id(&self, response: bool) -> Id {
        self.detached_ids
            .as_ref()
            .map(|ids| ids[0].clone())
            .unwrap_or_else(|| scroll_id(response).into())
    }
    pub(crate) fn query_id(&self, response: bool) -> Id {
        self.detached_ids
            .as_ref()
            .map(|ids| ids[1].clone())
            .unwrap_or_else(|| {
                Id::new(if response {
                    "response-query"
                } else {
                    "request-query"
                })
            })
    }

    pub(crate) fn selected_text<'a>(&'a self, raw: &'a str) -> Option<&'a str> {
        if self.all_selected && self.headers_folded() {
            Some(&self.document.text)
        } else if self.all_selected {
            Some(raw)
        } else {
            self.selection()
        }
    }

    pub(crate) fn explicit_selection<'a>(&'a self, raw: &'a str) -> Option<&'a str> {
        if !self.all_selected && self.selected_text.is_none() {
            return None;
        }
        self.selected_text(raw).filter(|text| !text.is_empty())
    }

    pub(crate) fn copied<'a>(&'a self, raw: &'a str) -> &'a str {
        self.selected_text(raw).unwrap_or(raw)
    }

    pub(crate) fn clipboard_text(&self, raw: &str, prettify: bool) -> String {
        if self.all_selected && (self.headers_folded() || (!prettify && self.options.mode.table()))
        {
            return self.document.text.clone();
        }
        if !prettify
            && !self.all_selected
            && let Some(selection) = self.selection()
        {
            return selection.to_owned();
        }
        let encoding = match self.source {
            Source::Http(_, encoding) => encoding,
            _ => PayloadEncoding::Utf8,
        };
        if !self.source.is_frame()
            && let Some((text, _, _)) =
                document::decoded_http(raw, usize::MAX, encoding, &self.options.body_charset)
        {
            return if prettify { pretty(&text) } else { text };
        }
        if prettify {
            pretty(raw)
        } else {
            raw.to_owned()
        }
    }

    pub(crate) fn decoded_charset(&self) -> Option<&str> {
        self.document.decoded_charset.as_deref()
    }

    // A highlighted search result alone is not an explicit selection. For a
    // complete byte-backed message Select All preserves original line endings.
    pub(crate) fn file_selection(&self) -> Option<&str> {
        if self.all_selected {
            return (!self.document.truncated
                && self.decoded_charset().is_none()
                && !matches!(self.source, Source::Http(_, encoding) if !encoding.is_utf8()))
            .then_some(self.document.text.as_str());
        }
        self.document
            .text
            .get(self.selected_text.clone()?)
            .filter(|text| !text.is_empty())
    }

    /// Select All and no selection both export the complete stored message.
    /// A partial selection uses the displayed text, excluding search highlights.
    pub(crate) fn intercept_file_selection(&self) -> Option<(&str, &str)> {
        if self.all_selected {
            return None;
        }
        let range = self.selected_text.as_ref()?;
        let text = self
            .document
            .text
            .get(range.clone())
            .filter(|s| !s.is_empty())?;
        let prefix = self
            .document
            .header_end
            .saturating_sub(range.start)
            .min(text.len());
        Some(text.split_at(prefix))
    }

    pub(crate) fn saved_file_selection<'a>(&'a self, raw: &'a str) -> Option<&'a str> {
        if self.all_selected && matches!(self.source, Source::Http(_, PayloadEncoding::Utf8)) {
            return Some(raw);
        }
        self.file_selection()
    }

    pub(crate) fn frame_file_selection(&self, key: kibo::websocket::FrameIndex) -> Option<&str> {
        match self.source {
            Source::Frame(current, _) if current == key => self.file_selection(),
            _ => None,
        }
    }

    /// Drop the previous message while keeping this editor's view preferences.
    /// Syncing a dummy request here would reset response-only views such as Render.
    pub(crate) fn clear_preview(&mut self) {
        if self.entry.take().is_none() {
            return;
        }
        self.pending = None;
        self.document = Document::default();
        self.matches = Matches::default();
        self.query.clear();
        self.all_selected = false;
        self.selected_text = None;
        self.reveal_headers = false;
        self.first = 0;
        self.visible_rows = 0;
        self.rebuild = true;
    }

    // Intercept reuses its HTTP pane for both sides of an exchange.
    pub(crate) fn set_response(&mut self, response: bool) {
        if self.side != usize::from(response) {
            self.side = usize::from(response);
            self.reveal_headers = false;
            self.rebuild = true;
        }
    }

    fn headers_folded(&self) -> bool {
        !self.reveal_headers && self.document.matching_headers > 0
    }

    pub(crate) fn configure(
        &mut self,
        side: usize,
        p: &super::settings::Preferences,
        old: Option<&super::settings::Preferences>,
    ) {
        self.side = side;
        if old.is_none_or(|o| o.pretty != p.pretty) {
            self.options.mode = if p.pretty { Mode::Pretty } else { Mode::Raw };
            self.rebuild = true;
        }
        if old.is_none_or(|o| o.endings != p.endings) {
            self.options.endings = p.endings;
            self.rebuild = true;
        }
        if old.is_none_or(|o| o.wrap != p.wrap) {
            self.options.no_wrap = !p.wrap;
        }
        if old.is_none_or(|o| o.case_sensitive != p.case_sensitive) {
            self.options.case_sensitive = p.case_sensitive;
            self.refresh_search();
        }
        if old.is_none_or(|o| o.regex != p.regex) {
            self.options.regex = p.regex;
            self.refresh_search();
        }
        if old.is_none_or(|o| o.editor_views != p.editor_views) {
            self.rebuild = true;
        }
        if self.options.mode == Mode::Pretty && p.highlight[side] && !self.prefs.highlight[side] {
            self.rebuild = true;
        }
        if old.is_none_or(|o| o.body_charset != p.body_charset) {
            self.options.body_charset.clone_from(&p.body_charset);
            self.rebuild = true;
        }
        if old.is_none_or(|o| o.hidden_headers[side] != p.hidden_headers[side]) {
            self.reveal_headers = false;
            self.rebuild = true;
        }
        self.prefs = p.clone();
    }
    pub(crate) fn inspector_selection(&self) -> Option<(usize, &str)> {
        let text = if self.all_selected {
            &self.document.text[..]
        } else {
            self.selection()?
        };
        Some((self.entry?, text))
    }

    pub(super) fn selection(&self) -> Option<&str> {
        if let Some(range) = &self.selected_text {
            return self.document.text.get(range.clone());
        }
        let active = self.matches.active?;
        self.document
            .text
            .get(self.matches.ranges.get(active)?.clone())
    }
    fn row_height(&self) -> f32 {
        let height = self.style.line_height(self.prefs.editor_size as f32);
        if self.options.mode.table() {
            height.max(20.)
        } else {
            height
        }
    }

    // Include the gutter rule and the gap in both layout and hit testing.
    fn text_inset(&self) -> f32 {
        if self.options.mode == Mode::Render
            || !self.prefs.line_numbers
            || self.document.text.is_empty()
        {
            return 0.;
        }
        self.style
            .gutter(self.document.highest_number, self.prefs.editor_size)
            + self.style.gap()
    }

    pub fn sync(&mut self, selected: Option<usize>, raw: &str, width: f32) -> bool {
        self.sync_content(selected, Source::default(), raw, width)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entry.is_none()
    }

    pub(crate) fn sync_http(
        &mut self,
        id: usize,
        raw: &str,
        encoding: PayloadEncoding,
        origin: HttpSource,
        width: f32,
    ) -> bool {
        self.sync_content(Some(id), Source::Http(origin, encoding), raw, width)
    }

    pub(crate) fn sync_history(
        &mut self,
        id: usize,
        raw: &str,
        encoding: PayloadEncoding,
        origin: HttpSource,
        width: f32,
        side: usize,
    ) -> (bool, Task<M>) {
        self.sync_offloaded(
            id,
            Source::Http(origin, encoding),
            encoding,
            raw,
            width,
            side,
        )
    }

    pub(crate) fn sync_frame_copy_async(
        &mut self,
        id: usize,
        raw: &str,
        encoding: PayloadEncoding,
        width: f32,
        target: usize,
    ) -> (bool, Task<M>) {
        self.sync_offloaded(
            id,
            Source::FrameCopy(encoding),
            encoding,
            raw,
            width,
            target,
        )
    }

    pub(crate) fn sync_search_async(
        &mut self,
        selected: Option<usize>,
        raw: &str,
        encoding: PayloadEncoding,
        width: f32,
        side: usize,
        search_id: iced::window::Id,
    ) -> (bool, Task<M>) {
        let Some(id) = selected else {
            return (
                self.sync_content(None, Source::default(), raw, width),
                Task::none(),
            );
        };
        self.sync_offloaded_with(
            id,
            Source::Http(HttpSource::History, encoding),
            encoding,
            raw,
            width,
            move |token, columns, result| {
                M::SearchWindow(
                    search_id,
                    crate::search::Event::DocumentReady(side, token, columns, result),
                )
            },
        )
    }

    fn sync_offloaded(
        &mut self,
        id: usize,
        source: Source,
        encoding: PayloadEncoding,
        raw: &str,
        width: f32,
        target: usize,
    ) -> (bool, Task<M>) {
        self.sync_offloaded_with(
            id,
            source,
            encoding,
            raw,
            width,
            move |token, columns, result| M::DocumentReady(target, token, columns, result),
        )
    }

    fn sync_offloaded_with(
        &mut self,
        id: usize,
        source: Source,
        encoding: PayloadEncoding,
        raw: &str,
        width: f32,
        make_msg: impl FnOnce(u64, usize, Result<Prepared, &'static str>) -> M + Send + 'static,
    ) -> (bool, Task<M>) {
        if raw.len() < 64 * 1024 {
            return (
                self.sync_content(Some(id), source, raw, width),
                Task::none(),
            );
        }
        // Apply preferences and clear the previous selection before formatting.
        if !self.sync_content(Some(id), source, "", width) {
            return (false, Task::none());
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let token = NEXT.fetch_add(1, Ordering::Relaxed);
        let raw = raw.to_owned();
        let options = self.options.clone();
        let frame = source.is_frame();
        let headers = self.prefs.hidden_headers[self.side].clone();
        let reveal = self.reveal_headers;
        let columns = self.columns;
        let latest = Arc::new(AtomicUsize::new(columns));
        let pane = Arc::downgrade(&latest);
        let highlight = self.prefs.highlight[self.side];
        let work = Prepared::render(pane, move || {
            let filter = (!frame && headers.enabled).then_some((&headers, reveal));
            let (document, syntax) = Document::uncolored(&raw, &options, encoding, frame, filter);
            (document, syntax.filter(|_| highlight))
        });
        let (task, handle) = Task::perform(work, move |result| match result {
            Ok(Some((width, prepared))) => make_msg(token, width, Ok(prepared)),
            Ok(None) => M::Ignore,
            Err(error) => make_msg(token, columns, Err(error)),
        })
        .abortable();
        self.pending = Some(PendingLayout {
            token,
            columns: latest,
            _task: handle.abort_on_drop(),
        });
        (true, task)
    }

    pub(crate) fn prepared(
        &mut self,
        token: u64,
        columns: usize,
        result: Result<Prepared, &'static str>,
    ) -> Result<(), &'static str> {
        if self
            .pending
            .as_ref()
            .is_none_or(|pending| pending.token != token)
        {
            return Ok(());
        }
        self.pending = None;
        let prepared = result?;
        if let Some(document) = prepared.0.lock().unwrap().take() {
            self.document = document;
            if self.columns != columns {
                self.document.reflow(self.columns);
            }
            self.refresh_search();
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn sync_frame_copy(
        &mut self,
        id: usize,
        raw: &str,
        encoding: PayloadEncoding,
        width: f32,
    ) -> bool {
        self.sync_content(Some(id), Source::FrameCopy(encoding), raw, width)
    }

    pub(crate) fn sync_socket(
        &mut self,
        key: kibo::websocket::FrameIndex,
        raw: &str,
        encoding: PayloadEncoding,
        width: f32,
    ) -> bool {
        self.sync_content(Some(key.0), Source::Frame(key, encoding), raw, width)
    }

    pub(crate) fn socket_text<'a>(
        &'a self,
        key: kibo::websocket::FrameIndex,
        raw: &'a str,
    ) -> &'a str {
        if matches!(self.source, Source::Frame(current, _) if current == key) {
            self.copied(raw)
        } else {
            raw
        }
    }

    fn sync_content(
        &mut self,
        selected: Option<usize>,
        source: Source,
        raw: &str,
        width: f32,
    ) -> bool {
        let mode = self.options.mode;
        let prefs = &self.prefs.editor_views[self.side];
        if !prefs.shown(mode)
            || (source.is_frame() && (mode.table() || mode == Mode::Render))
            || (self.side == 0 && mode == Mode::Render)
            || (self.side == 1 && mode.table() && mode != Mode::Headers)
        {
            self.options.mode = Mode::Raw;
            self.rebuild = true;
        }
        let changed =
            std::mem::take(&mut self.rebuild) || self.entry != selected || self.source != source;
        if changed {
            self.pending = None;
            self.all_selected = false;
            self.selected_text = None;
            if self.entry != selected || self.source != source {
                self.reveal_headers = false;
            }
            self.entry = selected;
            self.source = source;
            let headers = &self.prefs.hidden_headers[self.side];
            let filter = headers.enabled.then_some((headers, self.reveal_headers));
            self.document = match source {
                Source::Http(_, encoding) => {
                    Document::build_encoded(raw, &self.options, encoding, false, filter)
                }
                Source::Frame(_, encoding) | Source::FrameCopy(encoding) => {
                    Document::build(raw, &self.options, Some(encoding))
                }
            };
            self.first = 0;
            self.table_x = 0.;
            self.refresh_search();
        }
        let columns = if self.options.mode.table() {
            self.table_width = width;
            self.part_columns()
        } else if self.options.no_wrap {
            usize::MAX
        } else {
            ((width - self.text_inset() - 16.) / (0.6 * self.prefs.editor_size as f32)).max(16.)
                as usize
        };
        if changed || self.columns != columns {
            self.columns = columns;
            if let Some(pending) = &self.pending {
                pending.columns.store(columns, Ordering::Relaxed);
            }
            self.document.reflow(columns);
            if self.first >= self.document.lines.len() {
                self.first = 0;
            }
        }
        changed
    }

    pub(crate) fn swap_search_query(&mut self, other: &mut String) {
        if self.query != *other {
            std::mem::swap(&mut self.query, other);
            self.rebuild = true;
        }
    }

    fn refresh_search(&mut self) {
        self.matches = Matches::search(
            &self.document.text,
            &self.query,
            self.options.case_sensitive,
            self.options.regex,
        );
    }

    fn rendered_rows(&self) -> Range<usize> {
        let len = self.document.lines.len();
        // Before Iced reports the viewport, allow space for a full-height window.
        let rows = if self.visible_rows == 0 {
            128
        } else {
            self.visible_rows
        };
        let top = self.first.min(len.saturating_sub(rows));
        top.saturating_sub(OVERSCAN)..(top + rows + OVERSCAN).min(len)
    }

    fn match_offset(&mut self, byte: usize) -> operation::AbsoluteOffset {
        let line = self
            .document
            .lines
            .partition_point(|line| line.range.start <= byte)
            .saturating_sub(1);
        self.first = line.saturating_sub(2);
        let mut offset = operation::AbsoluteOffset {
            x: 0.,
            y: self.first as f32 * self.row_height(),
        };
        if let Some(row) = self.document.lines.get(line)
            && let Some(prefix) = self.document.text.get(row.range.start..byte)
        {
            if self.options.mode.table() {
                offset.x = self.part_match_x(prefix, row.number.is_none());
            } else if self.options.no_wrap {
                offset.x = prefix.chars().count().saturating_sub(4) as f32
                    * (self.prefs.editor_size as f32 * 0.55);
            }
        }
        offset
    }

    pub(crate) fn restore_scroll(&mut self, response: bool) -> Task<M> {
        // A message change should reveal a result, not make it the selection.
        let offset = if self.prefs.auto_scroll
            && let Some(hit) = self.matches.ranges.first()
        {
            self.match_offset(hit.start)
        } else {
            operation::AbsoluteOffset {
                x: 0.,
                y: self.first as f32 * self.row_height(),
            }
        };
        operation::scroll_to(self.body_id(response), offset)
    }

    pub fn handle(&mut self, response: bool, action: Action) -> Task<M> {
        use self::Action::*;
        if let Scroll { first, rows, x } = action {
            self.first = first;
            self.visible_rows = rows;
            self.table_x = x;
            return Task::none();
        }
        let mut offset = operation::AbsoluteOffset { x: 0., y: 0. };
        self.all_selected = matches!(action, SelectAll);
        self.selected_text = None;
        match action {
            Select(range) => {
                self.matches.active = None;
                let range = if self.options.mode.table()
                    && range.start <= self.document.text.len()
                    && self.document.text.is_char_boundary(range.start)
                {
                    self.part_cell(range)
                } else {
                    range
                };
                if !range.is_empty() && self.document.text.get(range.clone()).is_some() {
                    self.selected_text = Some(range);
                }
                return Task::none();
            }
            Activate | SelectAll => return Task::none(),
            FocusSearch => {
                return operation::focus(self.query_id(response))
                    .chain(operation::select_all(self.query_id(response)));
            }
            Find(q) => {
                self.query = q;
                self.refresh_search();
                self.first = 0;
                if self.prefs.auto_scroll && !self.matches.ranges.is_empty() {
                    return self.handle(response, Action::Next(true));
                }
            }
            Next(forward) => {
                let Some(byte) = self.matches.step(forward) else {
                    return Task::none();
                };
                offset = self.match_offset(byte);
            }
            Case => {
                self.options.case_sensitive = !self.options.case_sensitive;
                self.first = 0;
                self.refresh_search();
            }
            Regex => {
                self.options.regex = !self.options.regex;
                self.first = 0;
                self.refresh_search();
            }
            Page(_) => return Task::none(), // Handled by the editable hex view.
            Wrap => {
                self.options.no_wrap = !self.options.no_wrap;
                self.first = 0;
            }
            _ => {
                match action {
                    Mode(mode) => self.options.mode = mode,
                    BodyOnly => self.options.body_only = !self.options.body_only,
                    RevealHeaders => self.reveal_headers = !self.reveal_headers,
                    Endings => self.options.endings = !self.options.endings,
                    _ => unreachable!(),
                }
                // Rebuild on the next sync, even if the exchange is unchanged.
                self.rebuild = true;
            }
        }
        operation::scroll_to(self.body_id(response), offset)
    }

    pub fn settings(&self, response: bool) -> View<'_> {
        self.settings_panel(response, false)
    }

    pub(crate) fn intercept_settings(&self, response: bool) -> View<'_> {
        self.settings_panel(response, true)
    }

    fn settings_panel(&self, response: bool, shared_search: bool) -> View<'_> {
        let opt = &self.options;
        let toggle = move |name: &'static str, checked, event: Action| {
            checkbox(checked)
                .label(name)
                .text_size(14)
                .on_toggle(move |_| M::Pane(response, event.clone()))
        };
        let controls = if shared_search {
            search_preferences(&self.prefs)
        } else {
            column![
                toggle("Case sensitive", opt.case_sensitive, Action::Case),
                toggle("Regular expression", opt.regex, Action::Regex),
            ]
            .spacing(9)
            .into()
        };
        let search = column![bold("Search"), controls, hline(), bold("Display")].spacing(9);
        if opt.mode.table() {
            return search
                .push(btn("Message editor settings", crate::settings::Page::Editor.open()))
                .push(label(crate::platform::shortcut(
                    "Click a cell to select it. Ctrl+C copies the entire value, including wrapped lines.",
                )))
                .into();
        }
        search.push(column![
            toggle("Hide headers",opt.body_only,Action::BodyOnly),
            toggle("Word wrap",!opt.no_wrap,Action::Wrap),
            toggle("Show line endings",opt.endings,Action::Endings),
            self.decoded_charset().map(|charset| label(format!("Body decoded as {charset}"))),
            label("Search applies to the current view. Use Enter or the arrow buttons to move between results. Drag over text to select it. Copy uses the selection or the complete stored message.")
        ].spacing(9)).into()
    }

    fn spans(&self, range: Range<usize>) -> Vec<text::Span<'_, ()>> {
        self.spans_with_ink(range, INK)
    }

    fn spans_with_ink(&self, range: Range<usize>, base: Color) -> Vec<text::Span<'_, ()>> {
        let hits = &self.matches.ranges;
        let colors = if self.prefs.highlight[self.side] {
            &self.document.colors[..]
        } else {
            &[]
        };
        let active = self.matches.active.and_then(|n| hits.get(n));
        let mut at = range.start;
        let mut h = hits.partition_point(|hit| hit.end <= at);
        let mut c = colors.partition_point(|(r, _)| r.end <= at);
        let runs = &self.document.rendered;
        let mut r = runs.partition_point(|(range, _)| range.end <= at);
        let mut spans = Vec::new();
        while at < range.end {
            while h < hits.len() && hits[h].end <= at {
                h += 1;
            }
            while c < colors.len() && colors[c].0.end <= at {
                c += 1;
            }
            let mut end = range.end;
            let mut color = base;
            while r < runs.len() && runs[r].0.end <= at {
                r += 1;
            }
            let mut style = None;
            if let Some((run, attributes)) = runs.get(r) {
                if run.contains(&at) {
                    end = end.min(run.end);
                    style = Some(attributes);
                    if attributes.link {
                        color = ACCENT;
                    }
                } else {
                    end = end.min(run.start);
                }
            }
            if let Some((syntax, ink)) = colors.get(c) {
                if at >= syntax.start {
                    color = *ink;
                    end = end.min(syntax.end);
                } else {
                    end = end.min(syntax.start);
                }
            }
            let mut background = None;
            if let Some(hit) = hits.get(h) {
                if at >= hit.start {
                    background = Some(MATCH);
                    end = end.min(hit.end);
                } else {
                    end = end.min(hit.start);
                }
            }
            if let Some(hit) = active {
                if hit.contains(&at) {
                    background = Some(ACTIVE);
                    end = end.min(hit.end);
                } else if at < hit.start {
                    end = end.min(hit.start);
                }
            }
            if let Some(selection) = &self.selected_text {
                if selection.contains(&at) {
                    background = Some(ACCENT);
                    color = Color::WHITE;
                    end = end.min(selection.end);
                } else if at < selection.start {
                    end = end.min(selection.start);
                }
            }
            if self.all_selected {
                background = Some(ACTIVE);
            }
            color =
                if self.style == EditorStyle::Repeater && background.is_none() && style.is_none() {
                    document::repeater_ink(color, self.prefs.dark)
                } else if self.prefs.dark && background.is_none() && style.is_some_and(|s| s.link) {
                    Color::from_rgb8(130, 191, 255)
                } else {
                    document::standard_ink(color, self.prefs.dark && background.is_none())
                };
            let mut part = span(&self.document.text[at..end])
                .color(color)
                .background_maybe(background);
            if let Some(style) = style {
                let mut font = if style.mono { Font::MONOSPACE } else { FACE };
                if style.bold {
                    font.weight = iced::font::Weight::Bold;
                }
                if style.italic {
                    font.style = iced::font::Style::Italic;
                }
                part = part
                    .font(font)
                    .underline(style.link || style.underline)
                    .strikethrough(style.strike);
            }
            spans.push(part);
            at = end;
        }
        spans
    }

    pub(crate) fn contents(&self, response: bool) -> View<'_> {
        if self.options.mode.table() {
            return self.parts_table(response);
        }
        let wrap = !self.options.no_wrap;
        let length = if wrap { Fill } else { Length::Shrink };
        let mut lines = column![].width(length);
        let render = self.options.mode == Mode::Render;
        if render && self.document.text.is_empty() {
            let notice = if self.document.truncated {
                "Response too large to render inline. Use the Raw view."
            } else {
                "No visible response body to render."
            };
            lines = lines.push(container(label(notice)).padding(10));
        }
        let font = if render { FACE } else { self.style.font() };
        let inset = self.text_inset();
        let rule_x = inset - self.style.gap() - 1.;
        let current = self.matches.active.map(|n| self.matches.ranges[n].start);
        let range = self.rendered_rows();
        let row_height = self.row_height();
        if range.start > 0 {
            lines = lines.push(space().height(range.start as f32 * row_height));
        }
        for line in &self.document.lines[range.clone()] {
            let mut row = row![].height(self.row_height()).width(length);
            if inset > 0. {
                let number = line.number.map(|n| n.to_string()).unwrap_or_default();
                row = row
                    .push(
                        container(
                            label(number)
                                .font(self.style.font())
                                .size(self.style.number_size(self.prefs.editor_size as f32))
                                .line_height(text::LineHeight::Absolute(self.row_height().into()))
                                .color(if self.prefs.dark {
                                    Color::from_rgb8(138, 138, 138)
                                } else {
                                    Color::from_rgb8(120, 120, 120)
                                }),
                        )
                        .align_right(rule_x)
                        .padding(iced::Padding::ZERO.right(4)),
                    )
                    .push(if wrap {
                        space().width(1).into()
                    } else {
                        vline()
                    })
                    .push(space().width(self.style.gap()));
            }
            let text = rich_text(self.spans(line.range.clone()))
                .font(font)
                .size(self.prefs.editor_size as f32)
                .line_height(text::LineHeight::Absolute(self.row_height().into()))
                .wrapping(text::Wrapping::None);
            row = row.push(text);
            let highlight = current.is_some_and(|at| line.range.contains(&at));
            lines = lines.push(
                paper(
                    row,
                    if highlight {
                        SELECTED
                    } else if self.style == EditorStyle::Standard
                        && !render
                        && current.is_none()
                        && line.number == Some(1)
                    {
                        HEAD
                    } else {
                        WHITE
                    },
                )
                .clip(true),
            );
        }
        let remaining = self.document.lines.len() - range.end;
        if remaining > 0 {
            lines = lines.push(space().height(remaining as f32 * row_height));
        }
        if !wrap {
            // Keep horizontal scrolling stable when the widest line leaves the viewport.
            lines =
                lines.push(space().height(0).width(
                    inset + self.document.widest as f32 * self.prefs.editor_size as f32 * 0.6,
                ));
        }
        if self.document.truncated && !self.document.text.is_empty() {
            lines = lines.push(label(
                "Large message preview. Use Select all to copy the full stored text.",
            ));
        }
        let selection: View = iced::Element::new(selection::Selection {
            pane: self,
            response,
        });
        let mut area = scrollable(stack![lines, selection])
            .height(Fill)
            .width(Fill)
            .id(self.body_id(response));
        if self.document.lines.len() > 2 * OVERSCAN {
            area = area.on_scroll(move |viewport| {
                let first = (viewport.absolute_offset().y / row_height) as usize;
                let rows = (viewport.bounds().height / row_height).ceil() as usize + 1;
                M::Pane(response, Action::Scroll { first, rows, x: 0. })
            });
        }
        if !wrap {
            area = area.direction(scrollable::Direction::Both {
                vertical: Default::default(),
                horizontal: Default::default(),
            });
        }
        if wrap && inset > 0. {
            // The original gutter rule spans the blank area below the last line too.
            stack![area, row![space().width(rule_x), vline()]].into()
        } else {
            area.into()
        }
    }

    pub fn view(
        &self,
        response: bool,
        width: f32,
        layout: Layout,
        hidden: bool,
        short: bool,
    ) -> View<'_> {
        self.frame(response, width, layout, hidden, short, None)
    }

    // Share the same tab bar, inspector controls and search footer with Repeater.
    pub(super) fn frame<'a>(
        &'a self,
        response: bool,
        width: f32,
        layout: Layout,
        hidden: bool,
        short: bool,
        draft: Option<View<'a>>,
    ) -> View<'a> {
        let editing = draft.is_some();
        let repeater = editing || self.style == EditorStyle::Repeater;
        let send = move |a| M::Pane(response, a);
        let compact = width < 385.;
        let opt = &self.options;
        let condensed = layout == Layout::Stacked;
        let padding = if condensed {
            4
        } else if compact {
            7
        } else {
            15
        };
        let modes = self.prefs.editor_views[usize::from(response)].enabled(
            response && !self.source.is_frame(),
            !editing && !self.source.is_frame(),
        );
        let gap = if repeater && width >= 420. { 4. } else { 0. };
        let controls = if condensed { 225. } else { 122. };
        let room = width - controls - gap * (modes.len() + 4) as f32;
        let mut tabs = mode_tabs(opt.mode, modes, room, short, padding, move |mode| {
            send(Action::Mode(mode))
        })
        .spacing(gap);
        if opt.mode.table() {
            tabs = tabs.push(view_settings());
        }
        if ((!condensed && width >= 320.) || width >= 610.)
            && opt.mode != Mode::Render
            && !opt.mode.table()
        {
            if !self.source.is_frame() {
                tabs = tabs.push(action(
                    "\u{ed1a}",
                    "◌",
                    "Hide headers",
                    send(Action::BodyOnly),
                    opt.body_only,
                ));
            }
            tabs = tabs
                .push(wrap_toggle(opt.no_wrap, send(Action::Wrap)))
                .push(endings_toggle(opt.endings, send(Action::Endings)));
        }
        tabs = tabs.push(action(
            "\u{e700}",
            "☰",
            "Message actions",
            M::Toggle(if let Some(menu) = self.source.frame_menu() {
                menu
            } else if editing {
                Popup::Editor(crate::edit_menu::Menu::Draft)
            } else {
                Popup::Message(response)
            }),
            false,
        ));

        let mut heading = row![].align_y(Center);
        let single = matches!(layout, Layout::Single(_));
        if single {
            for (value, name) in [(false, "Request"), (true, "Response")] {
                let button = control(
                    bold(name).tone(if response == value { ACCENT } else { INK }),
                    M::Traffic(traffic::Event::Layout(Layout::Single(value))),
                    if response == value { SELECTED } else { CLEAR },
                )
                .padding([4, 7]);
                heading = heading.push(button);
            }
        } else {
            heading = heading.push(title(if self.source.is_frame() {
                "Message"
            } else if response {
                "Response"
            } else {
                "Request"
            }));
        }
        let mut tabs = Some(tabs);
        if condensed {
            heading = heading
                .push(space().width(8))
                .push(tabs.take())
                .push(space().width(5));
        } else {
            heading = heading.push(space().width(Fill));
        }
        if !self.tabs_only && (response || single) {
            if hidden {
                heading = heading
                    .push(action(
                        "\u{e8a1}",
                        "ⓘ",
                        "Show Inspector",
                        M::Traffic(traffic::Event::Inspector),
                        false,
                    ))
                    .push(space().width(5));
            }
            heading = heading.push(layout.picker());
        }
        let footer = SearchBar {
            query: &self.query,
            hits: &self.matches,
            id: if editing {
                Id::new("draft-query")
            } else {
                self.query_id(response)
            },
            custom: opt.regex || opt.case_sensitive,
            settings: M::Toggle(Popup::MessageOptions(response)),
        }
        .view(width, short, send);
        let body = draft.unwrap_or_else(|| {
            if self.pending.is_some() {
                return container(label("Loading message...")).center(Fill).into();
            }
            mouse_area(self.contents(response))
                .on_press(send(Action::Activate))
                .on_right_press(M::Toggle(if let Some(menu) = self.source.frame_menu() {
                    menu
                } else if self.detached_ids.is_some() {
                    Popup::Message(response)
                } else {
                    Popup::Editor(crate::edit_menu::Menu::Saved(response))
                }))
                .into()
        });
        let body = if repeater && !opt.mode.table() && opt.mode != Mode::Render {
            let left = if editing || self.prefs.line_numbers {
                0.
            } else {
                self.style.gap()
            };
            let margin = if short { 3. } else { 5. };
            // The editable text and its overlay are pinned one pixel above their clip.
            let top = if editing && opt.mode != Mode::Hex {
                margin + 1.
            } else {
                margin
            };
            paper(body, WHITE)
                .padding(iced::Padding::ZERO.top(top).bottom(margin).left(left))
                .width(Fill)
                .height(Fill)
                .clip(true)
                .into()
        } else {
            body
        };
        let heading = if repeater {
            paper(heading, BG)
        } else {
            container(heading)
        };
        let tabs = tabs.map(|row| {
            let row = if repeater {
                paper(row, BG)
            } else {
                container(row)
            };
            row.padding(iced::Padding::ZERO.right(if repeater { 10 } else { 7 }))
        });
        column![
            heading
                .padding([0, if repeater && !compact { 14 } else { 10 }])
                .center_y(if short { 28 } else { 42 }),
        ]
        .push(tabs)
        .push(hline())
        .push((!editing && self.document.matching_headers > 0).then(|| {
            let count = self.document.matching_headers;
            let verb = if self.reveal_headers {
                "Collapse"
            } else {
                "Show"
            };
            let noun = if count == 1 { "header" } else { "headers" };
            row![
                control(
                    label(format!("{verb} {count} {noun}")).tone(ACCENT),
                    send(Action::RevealHeaders),
                    HEAD,
                )
                .width(Fill)
                .padding([3, 9]),
                view_settings(),
            ]
            .align_y(Center)
        }))
        .push(body)
        .push(hline())
        .push(if repeater {
            paper(footer, BG).width(Fill).into()
        } else {
            footer
        })
        .width(Fill)
        .height(Fill)
        .into()
    }
}
