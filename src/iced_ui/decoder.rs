//! Iced editors project the saved Decoder recipe. Only a current worker result
//! may repopulate the panels below an edited source.
use super::{
    App, Message as M, Popup, Tab, View,
    edit_menu::{Command, Menu},
    widgets::*,
};
use iced::{
    Center, Color, Fill, Task,
    widget::{column, *},
};
use kibo::{
    core::Project,
    decoder::{
        LIMIT,
        decoder_tool::{self, DecoderTool, INLINE_BYTES as INLINE, Operation},
        transforms::{Kind, Transforms},
    },
};

use std::borrow::Cow;

const PAGE: usize = 8192;

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Decode => "Decode",
        Kind::Encode => "Encode",
        Kind::Hash => "Hash",
    }
}

fn is_zlib_header(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x78 && matches!(data[1], 0x01 | 0x5E | 0x9C | 0xDA)
}

fn needs_hex(data: &[u8]) -> bool {
    data.iter().any(|b| !matches!(b, 9 | 10 | 13 | 32..=126))
}

#[derive(Clone, Debug)]
pub enum Event {
    Change(text_editor::Action),
    Read(usize, text_editor::Action),
    Edit(usize),
    Insert(usize),
    Remove(usize),
    Ready(iced::widget::Id, Result<Box<Computed>, &'static str>),
    Paste(usize),
    Pasted(usize, iced::widget::Id, text_editor::Cursor, Option<String>),
    Convert(usize, Kind, &'static str),
    Converted(iced::widget::Id, Result<String, String>),
    Apply(usize, Kind, &'static str),
    Smart(usize),
    Filter(String),
    Hex(usize, bool),
    Page(usize, usize),
    Copy(usize),
    Copied(iced::widget::Id, Result<String, &'static str>),
    Cut(usize),
    Compare(usize),
    Undo,
    History(bool),
    Clear,
}

#[derive(Default)]
struct Stage {
    editor: text_editor::Content,
    bytes: Vec<u8>,
    hex: bool,
    op: Option<(Kind, &'static str)>,
    editing: bool,
    edited: bool,
    // End of the editable page in the underlying byte buffer.
    page_end: usize,
    error: String,
    page: usize,
}

impl Stage {
    fn render(&mut self, first: bool) {
        self.page = self.page.min(self.bytes.len().saturating_sub(1) / PAGE);
        let start = self.page * PAGE;
        self.page_end = if first {
            self.bytes.len()
        } else {
            (start + PAGE).min(self.bytes.len())
        };
        self.editor = text_editor::Content::with_text(&decoder_tool::format(
            &self.bytes[start..self.page_end],
            self.hex,
        ));
    }

    fn selected_text(&self) -> Option<String> {
        let selected = self.editor.selection().filter(|s| !s.is_empty())?;
        if !selected.contains('\n') {
            return Some(selected);
        }
        let cursor = self.editor.cursor();
        let start = cursor.position.line.min(cursor.selection?.line);

        // Iced's selection() normalizes CR and CRLF to LF.
        let mut exact = String::with_capacity(selected.len());
        for (i, text) in selected.split_inclusive('\n').enumerate() {
            if let Some(text) = text.strip_suffix('\n') {
                let ending = self.editor.line(start + i)?.ending.as_str();
                exact.push_str(text);
                exact.push_str(if ending.is_empty() { "\n" } else { ending });
            } else {
                exact.push_str(text);
            }
        }
        Some(exact)
    }

    fn copied(&self, first: bool) -> String {
        self.selected_text().unwrap_or_else(|| {
            if first {
                self.editor.text()
            } else {
                decoder_tool::format(&self.bytes, self.hex)
            }
        })
    }

    fn tint(&self, theme: &iced::Theme) -> Color {
        self.tint_over(surface(theme, WHITE), theme.extended_palette().is_dark)
    }

    fn tint_over(&self, ground: Color, dark: bool) -> Color {
        let Some((_, name)) = self.op else {
            return ground;
        };
        let [r, g, b] = match name {
            "url" | "url escapes" | "url key" | "url all" | "url double"
            | "url key (Unicode)" | "url all (Unicode)" | "form urlencoded" => [224, 60, 60],
            "html" | "html key" | "html decimal" | "html hex" | "quoted-printable" => {
                [232, 130, 12]
            }
            "base64" | "base64url" | "base64 (no pad)" | "powershell b64" => [212, 194, 0],
            "base32" | "base32hex" | "base58" | "ascii85" => [180, 155, 25],
            "ascii hex" | "hex escape" | "sql char" => [46, 160, 74],
            "hex" | "decimal" => {
                if dark {
                    [38, 100, 157]
                } else {
                    [38, 99, 156]
                }
            }
            "octal" | "unicode escape" | "unicode all" | "json string" => [31, 158, 168],
            "binary" => [192, 60, 192],
            "rot13" | "rot47" | "reverse" => [128, 96, 210],
            "gzip" | "deflate" | "raw deflate" | "brotli" | "lz4" | "lzw" => [224, 122, 122],
            "jwt" | "unix timestamp" => [65, 165, 195],
            _ => return ground,
        };
        let mix = |over: u8, under: f32| (over as f32 * 60. / 255. + under * 195.).round() as u8;
        Color::from_rgb8(mix(r, ground.r), mix(g, ground.g), mix(b, ground.b))
    }

    fn editor_message(i: usize, action: text_editor::Action) -> M {
        M::Decoder(if i == 0 {
            Event::Change(action)
        } else {
            Event::Read(i, action)
        })
    }

    fn key_binding(
        &self,
        i: usize,
        press: text_editor::KeyPress,
    ) -> Option<text_editor::Binding<M>> {
        use text_editor::Binding as B;
        if i == 0
            && matches!(press.status, text_editor::Status::Focused { .. })
            && press.modifiers.command()
            && !press.modifiers.alt()
            && let iced::keyboard::Key::Character(key) = press.key.as_ref()
        {
            let redo = match (key, press.modifiers.shift()) {
                ("z" | "Z", shift) => Some(shift),
                ("y" | "Y", false) => Some(true),
                _ => None,
            };
            if let Some(redo) = redo {
                return Some(B::Custom(M::Decoder(Event::History(redo))));
            }
        }
        let writable = i == 0 || self.editing;
        let binding = if writable {
            crate::shortcuts::editor_binding(
                &self.editor,
                |action| Self::editor_message(i, action),
                press,
            )
        } else {
            B::from_key_press(press)
        }?;
        match binding {
            B::Copy => Some(B::Custom(M::Decoder(Event::Copy(i)))),
            B::Cut if writable => Some(B::Custom(M::Decoder(Event::Cut(i)))),
            B::Paste if writable => Some(B::Custom(M::Decoder(Event::Paste(i)))),
            B::Move(_)
            | B::Select(_)
            | B::SelectWord
            | B::SelectAll
            | B::SelectLine
            | B::Unfocus => Some(binding),
            _ if writable => Some(binding),
            _ => None,
        }
    }

    fn body(&self, i: usize) -> View<'_> {
        let editor = text_editor(&self.editor)
            .id(format!("decoder-{i}"))
            .on_action(move |action| Self::editor_message(i, action))
            .key_binding(move |press| self.key_binding(i, press))
            .font(FACE)
            .size(13)
            .height(Fill)
            .style(move |theme, status| text_editor::Style {
                background: self.tint(theme).into(),
                border: iced::Border::default()
                    .width(1)
                    .color(surface(theme, LINE))
                    .rounded(6),
                ..text_editor::default(theme, status)
            });
        mouse_area(editor)
            .on_right_press(M::Toggle(Popup::Editor(Menu::Decoder(i))))
            .into()
    }

    fn controls<'a>(&'a self, i: usize, filter: &'a str) -> View<'a> {
        let choice = |name: &'static str, hex| {
            radio(name, hex, Some(self.hex), move |v| {
                M::Decoder(Event::Hex(i, v))
            })
            .style(|theme: &iced::Theme, status| radio::Style {
                dot_color: theme.palette().primary,
                border_color: theme.palette().primary,
                ..radio::default(theme, status)
            })
            .size(14)
            .spacing(5)
            .text_size(13)
        };
        let mut top = row![
            container(choice("Text", false)).width(57),
            container(choice("Hex", true)).width(82)
        ]
        .align_y(Center)
        .height(21);
        if i == 0 {
            let help = control(
                container(bold("?").size(15))
                    .center_x(21)
                    .center_y(21)
                    .style(|theme: &iced::Theme| container::Style {
                        border: iced::Border::default()
                            .width(2)
                            .rounded(11)
                            .color(theme.palette().text),
                        ..Default::default()
                    }),
                M::Toggle(Popup::DecoderHelp),
                CLEAR,
            )
            .padding(0);
            top = top.push(tooltip(
                help,
                paper(label("About Decoder"), HEAD).padding(5),
                tooltip::Position::Left,
            ));
        }
        let query = filter.trim();
        let mut controls = column![top].spacing(5).width(191);
        for kind in [Kind::Decode, Kind::Encode, Kind::Hash] {
            let selection = self.op.filter(|(k, _)| *k == kind).map(|(_, name)| name);
            let full = kind.panel_items();
            let options: Cow<'static, [&'static str]> = if query.is_empty() {
                Cow::Borrowed(full)
            } else {
                let mut filtered: Vec<&'static str> = full
                    .iter()
                    .copied()
                    .filter(|&name| contains_ascii_ci(name, query) || selection == Some(name))
                    .collect();
                if filtered.is_empty() {
                    filtered.extend(selection);
                }
                Cow::Owned(filtered)
            };
            let placeholder: Cow<'static, str> = if query.is_empty() {
                Cow::Borrowed(kind.prompt())
            } else {
                let matches = full
                    .iter()
                    .filter(|&&name| contains_ascii_ci(name, query))
                    .count();
                Cow::Owned(format!("{} ({matches})", kind.prompt()))
            };
            let picker = pick_list(options, selection, move |name| {
                M::Decoder(Event::Apply(i, kind, name))
            })
            .style(|theme: &iced::Theme, status| pick_list::Style {
                placeholder_color: theme.palette().text,
                background: surface(theme, WHITE).into(),
                ..pick_list::default(theme, status)
            })
            .placeholder(placeholder.into_owned())
            .text_size(13)
            .width(Fill)
            .padding([3, 8]);
            controls = controls.push(picker);
        }
        controls = controls.push(
            control(
                container(label("Smart decode")).center_x(Fill).center_y(24),
                M::Decoder(Event::Smart(i)),
                HEAD,
            )
            .padding(0)
            .width(Fill),
        );
        if !self.error.is_empty() {
            controls = controls.push(tooltip(
                container(
                    label(&self.error)
                        .tone(SEVERITIES[0])
                        .size(12)
                        .wrapping(text::Wrapping::None),
                )
                .width(Fill)
                .clip(true),
                paper(label(&self.error), HEAD).padding(5).max_width(320),
                tooltip::Position::Left,
            ));
        }
        controls.into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    Refresh,
    Smart,
    RenderInput(bool),
}

#[derive(Debug)]
struct Work {
    from: usize,
    chain: DecoderTool,
    data: Vec<u8>,
    hex: bool,
    request: Request,
}

#[derive(Clone, Debug)]
pub struct Computed {
    from: usize,
    chain: DecoderTool,
    panels: Vec<decoder_tool::Stage>,
    input: Option<(bool, String, text_editor::Content)>,
    smart_applied: bool,
}

impl Work {
    fn run(mut self) -> Computed {
        let input = if let Request::RenderInput(hex) = self.request {
            let input = decoder_tool::format(&self.data, hex);
            let editor = text_editor::Content::with_text(&input);
            Some((hex, input, editor))
        } else {
            None
        };
        let (panels, smart_applied) = if self.request == Request::Smart {
            self.chain.evaluate_smart(self.from, self.data, self.hex)
        } else {
            (self.chain.evaluate(self.from, self.data, self.hex), false)
        };
        Computed {
            from: self.from,
            chain: self.chain,
            panels,
            input,
            smart_applied,
        }
    }
}

struct Conversion {
    id: iced::widget::Id,
    // Invalidating a selection does not free the worker slot until it replies.
    target: Option<(usize, text_editor::Cursor)>,
}

fn convert_selection(text: String, hex: bool, kind: Kind, name: &str) -> Result<String, String> {
    let transforms = Transforms::default();
    let data = if hex {
        if !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
            || !text
                .bytes()
                .filter(u8::is_ascii_hexdigit)
                .count()
                .is_multiple_of(2)
        {
            return Err("Select complete hexadecimal byte pairs".into());
        }
        decoder_tool::parse(&text, true)
    } else {
        if text.chars().any(|ch| u32::from(ch) > 255) {
            return Err("Text view expects Latin-1 bytes".into());
        }
        decoder_tool::parse(&text, false)
    };
    if data.is_empty() || data.len() > LIMIT {
        return Err("Select between 1 byte and 4 MiB".into());
    }
    let bytes = transforms
        .apply(kind, name, &data)
        .map_err(|e| e.to_string())?;
    if bytes.len() > LIMIT {
        return Err("Output exceeds 4 MiB".into());
    }
    Ok(decoder_tool::format(&bytes, hex))
}

pub struct Pipeline {
    conversion: Option<Conversion>,
    stages: Vec<Stage>,
    pending_paste: Option<iced::widget::Id>,
    copying: Option<iced::widget::Id>,
    undo: Vec<(String, text_editor::Cursor)>,
    redo: Vec<(String, text_editor::Cursor)>,
    running: Option<iced::widget::Id>,
    // Coalesce edits by index. Snapshot the latest data only when the worker is free.
    pending: Option<(usize, Request)>,
    stale: bool,
    filter: String,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self {
            conversion: None,
            pending_paste: None,
            copying: None,
            undo: Vec::new(),
            redo: Vec::new(),
            stages: vec![Stage::default()],
            running: None,
            pending: None,
            stale: false,
            filter: String::new(),
        }
    }
}

impl Pipeline {
    pub(super) fn restore(&mut self, project: &mut Project) {
        let data = decoder_tool::parse(&project.decoder_input, project.decoder_hex);
        self.reset_input(project, data);
    }

    fn reset_input(&mut self, project: &mut Project, data: Vec<u8>) {
        self.cancel_paste();
        let running = self.running.take();
        let conversion = self.conversion.take();
        let filter = std::mem::take(&mut self.filter);
        *self = Self {
            running,
            conversion,
            filter,
            ..Self::default()
        };
        let first = &mut self.stages[0];
        first.hex = project.decoder_hex;
        first.bytes = data;
        first.editor = text_editor::Content::with_text(&project.decoder_input);
        self.recompute(project, 0, Request::Refresh);
    }

    pub(super) fn can_convert(&self, i: usize) -> bool {
        self.conversion.is_none() && !self.busy() && self.writable(i) && self.has_selection_at(i)
    }

    pub(super) fn writable(&self, i: usize) -> bool {
        self.stages
            .get(i)
            .is_some_and(|stage| i == 0 || stage.editing)
    }

    pub(super) fn cancel_paste(&mut self) {
        if let Some(conversion) = &mut self.conversion {
            conversion.target = None;
        }
        self.pending_paste = None;
    }

    pub(super) fn can_restore(&self, redo: bool) -> bool {
        !(if redo { &self.redo } else { &self.undo }).is_empty()
    }

    fn busy(&self) -> bool {
        self.pending.is_some() || (self.running.is_some() && !self.stale)
    }

    fn recompute(&mut self, project: &mut Project, from: usize, request: Request) {
        self.cancel_paste();
        self.pending = None;
        self.stale = self.running.is_some();
        self.stages.truncate(from + 1);
        let source = &mut self.stages[from];
        source.error.clear();
        source.op = project
            .decoder_chain
            .operation(from)
            .map(|op| (op.kind, op.name));
        source.edited = project.decoder_chain.is_edited(from);
        if source.op.is_none() && request == Request::Refresh {
            return;
        }
        if project.decoder_chain.needs_worker(from, source.bytes.len())
            || source.bytes.len() > INLINE
            || (request == Request::Smart
                && (source.bytes.starts_with(&[31, 139]) || is_zlib_header(&source.bytes)))
        {
            self.pending = Some((from, request));
            return;
        }
        let work = Work {
            from,
            request,
            chain: std::mem::take(&mut project.decoder_chain),
            data: std::mem::take(&mut source.bytes),
            hex: source.hex,
        };
        self.install(project, work.run());
    }

    pub(super) fn schedule(&mut self, project: &Project) -> Option<Task<M>> {
        if self.running.is_some() {
            return None;
        }
        let (from, request) = self.pending.take()?;
        let source = self.stages.get(from)?;
        let work = Work {
            from,
            request,
            chain: project.decoder_chain.clone(),
            data: source.bytes.clone(),
            hex: source.hex,
        };
        let id = iced::widget::Id::unique();
        self.running = Some(id.clone());
        self.stale = false;
        Some(Task::perform(
            crate::workers::run(move || Box::new(work.run())),
            move |result| M::Decoder(Event::Ready(id.clone(), result)),
        ))
    }

    fn install(&mut self, project: &mut Project, result: Computed) {
        project.decoder_chain = result.chain;
        // The user can switch the view of an earlier panel while work is in flight.
        for (i, stage) in self.stages.iter().enumerate().skip(1) {
            project.decoder_chain.change_view(i, stage.hex);
        }
        if let Some((hex, input, editor)) = result.input {
            project.decoder_input = input;
            project.decoder_hex = hex;
            self.stages[0].hex = hex;
            self.stages[0].editor = editor;
            self.undo.clear();
            self.redo.clear();
        }
        for (offset, panel) in result.panels.into_iter().enumerate() {
            let i = result.from + offset;
            while self.stages.len() <= i {
                self.stages.push(Stage::default());
            }
            let stage = &mut self.stages[i];
            stage.bytes = panel.bytes;
            stage.error = panel.error;
            stage.op = project
                .decoder_chain
                .operation(i)
                .map(|op| (op.kind, op.name));
            stage.edited = project.decoder_chain.is_edited(i);
            if offset != 0 {
                stage.hex = panel.hex;
                stage.render(false);
            }
        }
    }

    fn panel(&self, i: usize) -> View<'_> {
        let stage = &self.stages[i];
        let mut pane = column![container(stage.body(i)).height(140)].width(Fill);
        if i > 0 && stage.bytes.len() > PAGE {
            pane = pane.push(
                row![
                    link(
                        "‹",
                        M::Decoder(Event::Page(i, stage.page.saturating_sub(1)))
                    ),
                    label(format!(
                        "{} / {}",
                        stage.page + 1,
                        stage.bytes.len().div_ceil(PAGE)
                    )),
                    link("›", M::Decoder(Event::Page(i, stage.page + 1))),
                ]
                .align_y(Center)
                .spacing(8),
            );
        }
        let mut actions = row![label(format!("{} B", stage.bytes.len())).size(12)]
            .spacing(12)
            .align_y(Center);
        if let Some((kind, name)) = stage.op {
            actions = actions.push(label(format!("{} · {name}", kind_label(kind))).size(12));
        }
        if i > 0 {
            actions = actions.push(link(
                if stage.editing { "Done" } else { "Edit" },
                M::Decoder(Event::Edit(i)),
            ));
            if stage.edited {
                actions = actions.push(label("Modified"));
            }
        }
        if stage.op.is_some() {
            actions = actions
                .push(link("Insert step", M::Decoder(Event::Insert(i))))
                .push(link("Remove step", M::Decoder(Event::Remove(i))));
        }
        if self
            .conversion
            .as_ref()
            .and_then(|job| job.target.as_ref())
            .is_some_and(|(panel, _)| *panel == i)
        {
            actions = actions.push(label("Converting..."));
        }
        if self.busy() && i + 1 == self.stages.len() {
            actions = actions.push(label("Calculating..."));
        }
        pane = pane.push(actions);
        row![pane, stage.controls(i, &self.filter)]
            .spacing(10)
            .into()
    }

    #[cfg(test)]
    pub(super) fn has_selection(&self) -> bool {
        self.has_selection_at(0)
    }

    pub(super) fn has_selection_at(&self, i: usize) -> bool {
        self.stages
            .get(i)
            .is_some_and(|s| s.editor.cursor().selection.is_some())
    }

    pub(super) fn has_results(&self) -> bool {
        self.stages.len() > 1
    }

    pub fn view(&self) -> View<'_> {
        let steps = self.stages.len().saturating_sub(1);
        let input_bytes = self.stages.first().map_or(0, |s| s.bytes.len());
        let mut toolbar = row![
            label(format!(
                "{steps}/{} steps · {input_bytes} B · {}D/{}E/{}H",
                decoder_tool::MAX_OPERATIONS,
                Kind::Decode.panel_items().len(),
                Kind::Encode.panel_items().len(),
                Kind::Hash.panel_items().len(),
            ))
            .size(12),
            space().width(Fill),
            text_input("Filter codecs...", &self.filter)
                .on_input(|q| M::Decoder(Event::Filter(q)))
                .size(12)
                .width(180)
                .padding([3, 8]),
        ]
        .spacing(8)
        .align_y(Center);
        if !self.filter.is_empty() {
            toolbar = toolbar.push(
                control(label("×").size(12), M::Decoder(Event::Filter(String::new())), HEAD)
                    .padding([2, 6]),
            );
        }
        toolbar = toolbar
            .push(btn("Smart decode", M::Decoder(Event::Smart(0))))
            .push(btn("Clear", M::Decoder(Event::Clear)));
        let panels =
            (0..self.stages.len()).fold(column![toolbar].spacing(10), |rows, i| {
                rows.push(self.panel(i))
            });
        paper(
            scrollable(panels.padding(iced::Padding::from(10).top(12))).id("decoder-chain"),
            BG,
        )
        .width(Fill)
        .height(Fill)
        .into()
    }
}

impl App {
    pub(super) fn decoder_command(&mut self, i: usize, cmd: Command) -> Task<M> {
        use text_editor::Action;
        let Some(stage) = self.decoder.stages.get(i) else {
            return Task::none();
        };
        match cmd {
            Command::Cut if self.decoder.writable(i) => return self.decoder_event(Event::Cut(i)),
            Command::Copy => return self.decoder_event(Event::Copy(i)),
            Command::Paste if self.decoder.writable(i) => {
                let cursor = stage.editor.cursor();
                let request = iced::widget::Id::unique();
                self.decoder.pending_paste = Some(request.clone());
                return iced::clipboard::read()
                    .map(move |text| M::Decoder(Event::Pasted(i, request.clone(), cursor, text)));
            }
            Command::SelectAll if i == 0 => {
                return self.decoder_event(Event::Change(Action::SelectAll));
            }
            Command::SelectAll => return self.decoder_event(Event::Read(i, Action::SelectAll)),
            _ => {}
        }
        Task::none()
    }

    pub(super) fn set_decoder_input(&mut self, text: String) {
        self.set_decoder_bytes(text.into_bytes());
    }

    pub(super) fn set_decoder_bytes(&mut self, bytes: Vec<u8>) {
        let hex = needs_hex(&bytes);
        // Keep a lossless text snapshot available to Save while a large dump is formatted.
        let defer = hex && bytes.len() > INLINE;
        let text = decoder_tool::format(&bytes, hex && !defer);
        let changed = self.project.decoder_input != text
            || self.project.decoder_hex != hex
            || !self.project.decoder_chain.is_empty();
        self.mark_dirty_if(changed);
        self.project.decoder_input = text;
        self.project.decoder_hex = hex && !defer;
        self.project.decoder_chain = DecoderTool::default();
        self.decoder.reset_input(&mut self.project, bytes);
        if defer {
            self.decoder
                .recompute(&mut self.project, 0, Request::RenderInput(true));
        }
    }

    pub(super) fn decoder_event(&mut self, event: Event) -> Task<M> {
        use self::Event::*;
        if matches!(event, Undo | History(_) | Compare(_) | Clear)
            && matches!(self.popup, Some(Popup::Editor(Menu::Decoder(_))))
        {
            self.popup = None;
        }
        let pipeline = &mut self.decoder;
        let mut update_input = None;
        let mut show_last = false;
        match event {
            Convert(i, kind, name) if pipeline.can_convert(i) => {
                self.popup = None;
                let stage = &pipeline.stages[i];
                let Some(text) = stage.selected_text() else {
                    return Task::none();
                };
                let hex = stage.hex;
                let id = iced::widget::Id::unique();
                pipeline.conversion = Some(Conversion {
                    id: id.clone(),
                    target: Some((i, stage.editor.cursor())),
                });
                return Task::perform(
                    crate::workers::run(move || convert_selection(text, hex, kind, name)),
                    move |result| {
                        M::Decoder(Converted(
                            id.clone(),
                            result
                                .map_err(String::from)
                                .and_then(std::convert::identity),
                        ))
                    },
                );
            }
            Converted(id, result)
                if pipeline
                    .conversion
                    .as_ref()
                    .is_some_and(|work| work.id == id) =>
            {
                let Some((i, cursor)) = pipeline.conversion.take().and_then(|work| work.target)
                else {
                    return Task::none();
                };
                if self.tab != Tab::Decoder
                    || self.popup.is_some()
                    || !pipeline.writable(i)
                    || pipeline.stages[i].editor.cursor() != cursor
                {
                    return Task::none();
                }
                let replacement = match result {
                    Err(error) => {
                        pipeline.stages[i].error = error;
                        return Task::none();
                    }
                    Ok(text) => text,
                };
                pipeline.stages[i].error.clear();
                let edit = if replacement.is_empty() {
                    text_editor::Edit::Delete
                } else {
                    text_editor::Edit::Paste(replacement.into())
                };
                let action = text_editor::Action::Edit(edit);
                return self.decoder_event(if i == 0 {
                    Change(action)
                } else {
                    Read(i, action)
                });
            }
            Change(action) => {
                let changed = action.is_edit();
                let editor = &mut pipeline.stages[0].editor;
                let cursor = editor.cursor();
                editor.perform(action);
                if changed {
                    let old = &self.project.decoder_input;
                    let input = editor.text();
                    if *old == input {
                        return Task::none();
                    }
                    pipeline.redo.clear();
                    if old.len() <= 256 * 1024 && input.len() <= 256 * 1024 {
                        if pipeline.undo.len() == 32 {
                            pipeline.undo.remove(0);
                        }
                        pipeline
                            .undo
                            .push((std::mem::take(&mut self.project.decoder_input), cursor));
                    } else {
                        pipeline.undo.clear();
                    }
                    update_input = Some(input);
                }
            }
            Edit(i) if i > 0 && i < pipeline.stages.len() => {
                pipeline.cancel_paste();
                let stage = &mut pipeline.stages[i];
                stage.editing = !stage.editing;
                if stage.editing {
                    return operation::focus(format!("decoder-{i}"));
                }
                stage.render(false);
            }
            Read(i, action) if i > 0 && i < pipeline.stages.len() => {
                let stage = &mut pipeline.stages[i];
                if !action.is_edit() {
                    stage.editor.perform(action);
                } else if stage.editing {
                    stage.editor.perform(action);
                    let data = decoder_tool::parse(&stage.editor.text(), stage.hex);
                    let start = (stage.page.saturating_mul(PAGE)).min(stage.bytes.len());
                    let page_end = stage.page_end.clamp(start, stage.bytes.len());
                    let end = start.saturating_add(data.len());
                    stage.bytes.splice(start..page_end, data);
                    stage.page_end = end;
                    self.project.decoder_chain.edit(i, &stage.bytes);
                    pipeline.recompute(&mut self.project, i, Request::Refresh);
                    self.mark_dirty();
                }
            }
            Paste(i) => return self.decoder_command(i, Command::Paste),
            Pasted(i, request, cursor, value)
                if pipeline.pending_paste.as_ref() == Some(&request) =>
            {
                pipeline.pending_paste = None;
                if self.tab == Tab::Decoder
                    && self.popup.is_none()
                    && pipeline.writable(i)
                    && cursor == pipeline.stages[i].editor.cursor()
                    && let Some(value) = value.filter(|s| !s.is_empty())
                {
                    let action = text_editor::Action::Edit(text_editor::Edit::Paste(value.into()));
                    return self.decoder_event(if i == 0 {
                        Change(action)
                    } else {
                        Read(i, action)
                    });
                }
            }
            History(redo) => {
                let (from, to) = if redo {
                    (&mut pipeline.redo, &mut pipeline.undo)
                } else {
                    (&mut pipeline.undo, &mut pipeline.redo)
                };
                if let Some((input, cursor)) = from.pop() {
                    let editor = &mut pipeline.stages[0].editor;
                    to.push((
                        std::mem::take(&mut self.project.decoder_input),
                        editor.cursor(),
                    ));
                    *editor = text_editor::Content::with_text(&input);
                    editor.move_to(cursor);
                    update_input = Some(input);
                }
            }
            Ready(id, result) if pipeline.running.as_ref() == Some(&id) => {
                pipeline.running = None;
                if std::mem::take(&mut pipeline.stale) {
                    return Task::none();
                }
                match result {
                    Ok(result) => {
                        let changed = result.smart_applied || result.input.is_some();
                        pipeline.install(&mut self.project, *result);
                        self.mark_dirty_if(changed);
                    }
                    Err(error) => {
                        if let Some(stage) = pipeline.stages.last_mut() {
                            stage.error = error.into();
                        }
                    }
                }
            }
            Undo if !self.project.decoder_chain.is_empty() => {
                return self.decoder_event(Remove(self.project.decoder_chain.len() - 1));
            }
            Clear => self.set_decoder_input(String::new()),
            Remove(i) if self.project.decoder_chain.remove(i) => {
                let source = i.min(pipeline.stages.len().saturating_sub(1));
                pipeline.recompute(&mut self.project, source, Request::Refresh);
                self.mark_dirty();
            }
            Apply(i, ..) | Insert(i) if i < pipeline.stages.len() => {
                let chain = &mut self.project.decoder_chain;
                let change = match event {
                    Apply(_, kind, name) => chain.apply(i, Operation { kind, name }),
                    _ => chain.insert(
                        i,
                        Operation {
                            kind: Kind::Encode,
                            name: "plain",
                        },
                    ),
                };
                if let Err(error) = change {
                    pipeline.stages[i].error = error.into();
                } else {
                    show_last = i + 1 == pipeline.stages.len();
                    pipeline.recompute(&mut self.project, i, Request::Refresh);
                    self.mark_dirty();
                }
            }
            Smart(i) if i < pipeline.stages.len() => {
                show_last = i + 1 == pipeline.stages.len();
                pipeline.recompute(&mut self.project, i, Request::Smart);
                if !pipeline.busy() && pipeline.stages[i].error.is_empty() {
                    self.mark_dirty();
                }
            }
            Filter(query) => pipeline.filter = query,
            Hex(i, value) if i < pipeline.stages.len() && pipeline.stages[i].hex != value => {
                pipeline.cancel_paste();
                if i == 0 && pipeline.stages[0].bytes.len() > INLINE {
                    pipeline.recompute(&mut self.project, 0, Request::RenderInput(value));
                } else {
                    let stage = &mut pipeline.stages[i];
                    stage.hex = value;
                    stage.render(i == 0);
                    if i == 0 {
                        self.project.decoder_input = stage.editor.text();
                        self.project.decoder_hex = value;
                        pipeline.undo.clear();
                        pipeline.redo.clear();
                    } else {
                        self.project.decoder_chain.change_view(i, value);
                    }
                    self.mark_dirty();
                }
            }
            Page(i, page) if i > 0 && i < pipeline.stages.len() => {
                pipeline.cancel_paste();
                let stage = &mut pipeline.stages[i];
                stage.page = page.min(stage.bytes.len().saturating_sub(1) / PAGE);
                stage.render(false);
            }
            Copied(id, result) if pipeline.copying.as_ref() == Some(&id) => {
                pipeline.copying = None;
                match result {
                    Ok(text) => return iced::clipboard::write(text),
                    Err(error) => self.status = error.into(),
                }
            }
            Copy(i) if i < pipeline.stages.len() => {
                let stage = &pipeline.stages[i];
                if i > 0 && stage.bytes.len() > INLINE && stage.editor.cursor().selection.is_none()
                {
                    if pipeline.copying.is_some() {
                        return Task::none();
                    }
                    let id = iced::widget::Id::unique();
                    pipeline.copying = Some(id.clone());
                    let data = stage.bytes.clone();
                    let hex = stage.hex;
                    return Task::perform(
                        crate::workers::run(move || decoder_tool::format(&data, hex)),
                        move |result| M::Decoder(Copied(id.clone(), result)),
                    );
                }
                pipeline.copying = None;
                return iced::clipboard::write(stage.copied(i == 0));
            }
            Cut(i) if pipeline.writable(i) => {
                if let Some(selection) = pipeline.stages[i].selected_text() {
                    let action = text_editor::Action::Edit(text_editor::Edit::Delete);
                    let task = self.decoder_event(if i == 0 {
                        Change(action)
                    } else {
                        Read(i, action)
                    });
                    return Task::batch([task, iced::clipboard::write(selection)]);
                }
            }
            Compare(i) if i < pipeline.stages.len() => {
                let data = pipeline.stages[i].bytes.clone();
                if data.is_empty() {
                    return Task::none();
                }
                self.go(Tab::Comparer, 0);
                return self.add_comparison_item(data, None);
            }
            _ => {}
        }
        if let Some(input) = update_input {
            let stage = &mut self.decoder.stages[0];
            stage.bytes = decoder_tool::parse(&input, stage.hex);
            self.project.decoder_chain.edit(0, &stage.bytes);
            self.project.decoder_input = input;
            self.project.decoder_hex = self.decoder.stages[0].hex;
            self.decoder
                .recompute(&mut self.project, 0, Request::Refresh);
            self.mark_dirty();
        }
        if show_last {
            operation::snap_to_end("decoder-chain")
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kibo::decoder::transforms::spaced_hex;
    #[test]
    fn decoder_keeps_message_bytes_and_distinguishes_edit_history_from_stages() {
        use text_editor::{Action, Edit};
        let mut app = App::default();
        let raw = "café\0🍵";
        app.set_decoder_input(raw.into());
        assert!(app.project.decoder_hex);
        assert_eq!(app.project.decoder_input, spaced_hex(raw.as_bytes()));
        assert_eq!(app.decoder.stages[0].bytes, raw.as_bytes());
        app.set_decoder_input("SGVsbG8=".into());
        let _ = app.decoder_event(Event::Smart(0));
        assert!(app.decoder.stages[0].op.is_some());
        let _ = app.decoder_event(Event::Change(Action::SelectAll));
        let _ = app.decoder_event(Event::Change(Action::Edit(Edit::Paste(
            "V29ybGQ=".to_owned().into(),
        ))));
        assert_eq!(app.decoder.stages[1].bytes, b"World");
        let _ = app.decoder_event(Event::History(false));
        assert_eq!(app.decoder.stages[1].bytes, b"Hello");
        assert!(app.decoder.has_selection());
        let _ = app.decoder_event(Event::History(true));
        assert_eq!(app.decoder.stages[1].bytes, b"World");
        let _ = app.decoder_event(Event::Undo);
        assert!(!app.decoder.has_results());
        assert!(app.decoder.stages[0].op.is_none());
        assert_eq!(app.project.decoder_input, "V29ybGQ=");
        let _ = app.decoder_event(Event::Hex(0, true));
        assert!(!app.decoder.can_restore(false));
    }

    #[test]
    fn result_selection_is_copyable_and_cannot_modify_the_input_or_output() {
        use text_editor::{Action, Edit, Motion};
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("SGVsbG8=".into());
        let _ = app.decoder_event(Event::Smart(0));
        for _ in 0..2 {
            let _ = app.decoder_event(Event::Read(1, Action::Select(Motion::Right)));
        }
        assert_eq!(app.decoder.stages[1].copied(false), "He");
        let _ = app.decoder_event(Event::Read(1, Action::Edit(Edit::Insert('!'))));
        let _ = app.decoder_command(1, Command::Cut);
        let _ = app.decoder_command(1, Command::Paste);
        assert_eq!(app.decoder.stages[1].editor.text(), "Hello");
        assert_eq!(app.decoder.stages[1].bytes, b"Hello");
        assert_eq!(app.project.decoder_input, "SGVsbG8=");
        let _ = app.decoder_event(Event::Hex(1, true));
        assert_eq!(app.decoder.stages[1].copied(false), "48 65 6c 6c 6f");
        let _ = app.decoder_command(0, Command::SelectAll);
        let _ = app.decoder_event(Event::Change(Action::Edit(Edit::Paste(
            "V29ybGQ=".to_owned().into(),
        ))));
        assert_eq!(app.project.decoder_input, "V29ybGQ=");
        assert_eq!(app.decoder.stages[1].bytes, b"World");
        assert_eq!(app.decoder.stages[1].editor.text(), spaced_hex(b"World"));
    }

    #[tokio::test]
    async fn decoder_clipboard_cut_keeps_line_endings_through_undo_and_redo() {
        use iced::futures::StreamExt;
        use iced_runtime::{Action, clipboard};

        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("first\r\nsecond\rthird\n".into());
        let _ = app.update(M::Decoder(Event::Apply(0, Kind::Encode, "plain")));
        let _ = app.update(M::Decoder(Event::Change(text_editor::Action::SelectAll)));
        app.popup = Some(Popup::Editor(Menu::Decoder(0)));
        let task = app.update(M::EditMenu(Command::Cut));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Write { contents, .. })) =
            stream.next().await
        else {
            panic!("expected clipboard write");
        };
        assert_eq!(contents, "first\r\nsecond\rthird\n");
        assert!(app.decoder.stages[1].bytes.is_empty());

        let _ = app.update(M::Decoder(Event::History(false)));
        assert_eq!(app.decoder.stages[0].copied(true), contents);
        assert!(app.decoder.has_selection());
        assert_eq!(app.decoder.stages[1].bytes, contents.as_bytes());
        let _ = app.update(M::Decoder(Event::History(true)));
        assert!(!app.decoder.has_selection());
        assert!(app.decoder.stages[1].bytes.is_empty());
    }

    #[tokio::test]
    async fn keyboard_paste_replaces_selection_via_clipboard_task_and_is_undoable() {
        use iced::{futures::StreamExt, keyboard};
        use iced_runtime::{Action, clipboard};
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("old".into());
        let _ = app.decoder_command(0, Command::SelectAll);
        let press = text_editor::KeyPress {
            key: keyboard::Key::Character("v".into()),
            modified_key: keyboard::Key::Character("v".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::KeyV),
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            status: text_editor::Status::Focused { is_hovered: false },
        };
        let Some(text_editor::Binding::Custom(message)) =
            app.decoder.stages[0].key_binding(0, press.clone())
        else {
            panic!("keyboard paste must use the application clipboard task");
        };
        assert!(app.decoder.stages[0].key_binding(1, press).is_none());

        let mut stream = iced_runtime::task::into_stream(app.update(message)).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
        else {
            panic!("expected clipboard read");
        };
        assert_eq!(app.project.decoder_input, "old");
        channel.send(Some("new\r\nvalue".into())).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected clipboard reply");
        };
        let _ = app.update(message);
        assert_eq!(app.project.decoder_input, "new\r\nvalue");
        let _ = app.update(M::Decoder(Event::History(false)));
        assert_eq!(app.project.decoder_input, "old");
        assert!(app.decoder.has_selection());
    }

    #[tokio::test]
    async fn clipboard_reply_cannot_paste_into_a_replaced_input_with_the_same_cursor() {
        use iced::futures::StreamExt;
        use iced_runtime::{Action, clipboard};

        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("old".into());
        for replace in [true, false] {
            app.popup = Some(Popup::Editor(Menu::Decoder(0)));
            let task = app.update(M::EditMenu(Command::Paste));
            let mut stream = iced_runtime::task::into_stream(task).unwrap();
            let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) =
                stream.next().await
            else {
                panic!("expected clipboard read");
            };
            if replace {
                app.set_decoder_input("new".into());
            }
            channel.send(Some("paste".into())).unwrap();
            let Some(Action::Output(message)) = stream.next().await else {
                panic!("expected clipboard reply");
            };
            let _ = app.update(message);
            assert_eq!(
                app.project.decoder_input,
                if replace { "new" } else { "pastenew" }
            );
        }
    }

    #[tokio::test]
    async fn returning_to_decoder_rejects_a_paste_started_before_leaving() {
        use iced::futures::StreamExt;
        use iced_runtime::{Action, clipboard};

        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("original".into());
        let _ = app.decoder_command(0, Command::SelectAll);
        let task = app.update(M::Decoder(Event::Paste(0)));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
        else {
            panic!("expected clipboard read");
        };
        let _ = app.update(M::Go(Tab::Comparer, 0));
        let _ = app.update(M::Go(Tab::Decoder, 0));
        assert!(app.decoder.has_selection());
        channel.send(Some("stale".into())).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected clipboard reply");
        };
        let _ = app.update(message);
        assert_eq!(app.project.decoder_input, "original");
        assert!(app.decoder.has_selection());
        assert!(!app.decoder.can_restore(false));
    }

    #[test]
    fn paging_a_result_clears_selection_and_copy_without_selection_keeps_all_bytes() {
        let mut app = App::default();
        let input = "a".repeat(PAGE) + "tail";
        app.set_decoder_input(input.clone());
        let _ = app.decoder_event(Event::Apply(0, Kind::Encode, "plain"));
        let _ = app.decoder_command(1, Command::SelectAll);
        assert_eq!(app.decoder.stages[1].copied(false).len(), PAGE);
        let _ = app.decoder_event(Event::Page(1, 1));
        assert_eq!(app.decoder.stages[1].editor.text(), "tail");
        assert_eq!(app.decoder.stages[1].copied(false), input);
        let _ = app.decoder_event(Event::Hex(1, true));
        assert_eq!(app.decoder.stages[1].editor.text(), spaced_hex(b"tail"));
    }

    #[test]
    fn rust_hash_choices_and_byte_transforms_work_in_the_pipeline() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("Hello".into());
        for &name in Kind::Hash.items() {
            crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Hash, name)));
            assert!(app.decoder.stages[0].error.is_empty(), "{name}");
            let min_len = if matches!(name, "CRC32" | "Adler-32" | "FNV-1a-32") {
                4
            } else if name == "FNV-1a-64" {
                8
            } else {
                16
            };
            assert!(app.decoder.stages[1].bytes.len() >= min_len, "{name}");
        }
        for &name in Kind::Encode.items() {
            app.set_decoder_input("Hello".into());
            crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Encode, name)));
            crate::tests::finish(&mut app, M::Decoder(Event::Apply(1, Kind::Decode, name)));
            assert!(app.decoder.stages[0].error.is_empty(), "encode {name}");
            assert!(app.decoder.stages[1].error.is_empty(), "decode {name}");
            assert_eq!(&app.decoder.stages[2].bytes, b"Hello", "{name}");
        }
    }

    #[test]
    fn changing_an_earlier_operation_retains_the_tail_and_edits_rerun_it() {
        let mut app = App::default();
        app.set_decoder_input("a".into());
        let _ = app.decoder_event(Event::Apply(0, Kind::Encode, "base64"));
        let _ = app.decoder_event(Event::Smart(1));
        assert_eq!(app.decoder.stages[2].bytes, b"a");
        let _ = app.decoder_event(Event::Change(text_editor::Action::Edit(
            text_editor::Edit::Insert('b'),
        )));
        assert_eq!(app.decoder.stages[2].bytes, b"ba");
        let _ = app.decoder_event(Event::Apply(0, Kind::Hash, "SHA-256"));
        assert_eq!(app.decoder.stages.len(), 3);
        assert_eq!(app.decoder.stages[1].bytes.len(), 32);
        assert_eq!(app.decoder.stages[1].op, Some((Kind::Decode, "base64")));
        assert!(!app.decoder.stages[1].hex);
        let _ = app.decoder_event(Event::Undo);
        assert_eq!(app.decoder.stages.len(), 2);
        let _ = app.decoder_event(Event::Undo);
        assert_eq!(app.decoder.stages.len(), 1);
        assert!(app.decoder.stages[0].op.is_none());
    }

    #[test]
    fn invalid_input_does_not_discard_bytes_and_hex_is_editable() {
        let mut app = App::default();
        app.set_decoder_input("!!!".into());
        let _ = app.decoder_event(Event::Apply(0, Kind::Decode, "base64"));
        assert!(!app.decoder.stages[0].error.is_empty());
        assert_eq!(app.decoder.stages[1].bytes, b"!!!");
        let _ = app.decoder_event(Event::Hex(0, true));
        assert_eq!(app.project.decoder_input, "21 21 21");
        assert!(app.project.decoder_hex);
        let _ = app.decoder_event(Event::Hex(0, false));
        assert_eq!(app.project.decoder_input, "!!!");
        let _ = app.decoder_event(Event::Clear);
        assert_eq!(app.decoder.stages.len(), 1);
        assert!(app.project.decoder_input.is_empty());
    }

    #[test]
    fn middle_edits_and_view_changes_survive_project_reload_then_follow_new_input() {
        use text_editor::{Action, Edit};
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("A".into());
        let _ = app.decoder_event(Event::Apply(0, Kind::Encode, "base64"));
        let _ = app.decoder_event(Event::Apply(1, Kind::Encode, "url"));
        assert_eq!(app.decoder.stages[2].bytes, b"QQ%3D%3D");
        let _ = app.decoder_event(Event::Insert(1));
        assert_eq!(app.decoder.stages.len(), 4);
        let _ = app.decoder_event(Event::Apply(1, Kind::Decode, "base64"));
        assert_eq!(app.decoder.stages[3].bytes, b"A");
        let _ = app.decoder_event(Event::Remove(1));
        assert_eq!(app.decoder.stages.len(), 3);
        let _ = app.decoder_event(Event::Edit(1));
        let _ = app.decoder_event(Event::Read(1, Action::SelectAll));
        let _ = app.decoder_event(Event::Read(
            1,
            Action::Edit(Edit::Paste("x y".to_owned().into())),
        ));
        assert_eq!(app.decoder.stages[2].bytes, b"x%20y");
        let _ = app.decoder_event(Event::Hex(1, true));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recipe.osrust");
        app.project.save(&path).unwrap();
        let mut reopened = App::default();
        reopened.replace(Project::load(&path).unwrap(), "recipe.osrust".into());
        assert_eq!(reopened.decoder.stages[1].editor.text(), "78 20 79");
        assert_eq!(reopened.decoder.stages[2].bytes, b"x%20y");
        let _ = reopened.decoder_event(Event::Change(Action::SelectAll));
        let _ = reopened.decoder_event(Event::Change(Action::Edit(Edit::Paste(
            "B".to_owned().into(),
        ))));
        assert_eq!(reopened.decoder.stages[1].editor.text(), "51 67 3d 3d");
        let _ = reopened.decoder_event(Event::Hex(1, false));
        assert_eq!(reopened.decoder.stages[1].editor.text(), "Qg==");
        assert_eq!(reopened.decoder.stages[2].bytes, b"Qg%3D%3D");
        assert_eq!(reopened.decoder.stages.len(), 3);
        let _ = reopened.decoder_event(Event::Clear);
        assert!(reopened.project.decoder_chain.is_empty());
    }

    #[test]
    fn editing_a_page_preserves_bytes_outside_its_range() {
        use text_editor::{Action, Edit};
        let mut app = App::default();
        let input = "a".repeat(PAGE) + "old";
        app.set_decoder_input(input);
        for i in 0..2 {
            let _ = app.decoder_event(Event::Apply(i, Kind::Encode, "plain"));
        }
        let _ = app.decoder_event(Event::Page(1, 1));
        let _ = app.decoder_event(Event::Edit(1));
        let _ = app.decoder_event(Event::Read(1, Action::SelectAll));
        let _ = app.decoder_event(Event::Read(
            1,
            Action::Edit(Edit::Paste("longer".to_owned().into())),
        ));
        let _ = app.decoder_event(Event::Read(1, Action::Edit(Edit::Insert('!'))));
        assert_eq!(
            app.decoder.stages[2].bytes,
            ("a".repeat(PAGE) + "longer!").as_bytes()
        );
    }

    #[test]
    fn binary_views_do_not_reparse_or_normalize_bytes() {
        let mut app = App::default();
        let raw: Vec<_> = (0..=255).collect();
        app.set_decoder_bytes(raw.clone());
        let _ = app.decoder_event(Event::Apply(0, Kind::Encode, "plain"));
        for i in [1, 0] {
            for hex in [false, true] {
                let _ = app.decoder_event(Event::Hex(i, hex));
                assert_eq!(app.decoder.stages[0].bytes, raw);
                assert_eq!(app.decoder.stages[1].bytes, raw);
                assert_eq!(app.decoder.stages[i].hex, hex);
            }
        }
    }

    async fn completion(task: Task<M>) -> M {
        use iced::futures::StreamExt;
        let mut stream = iced_runtime::task::into_stream(task).expect("scheduled worker");
        while let Some(action) = stream.next().await {
            if let iced_runtime::Action::Output(
                message @ M::Decoder(Event::Ready(..) | Event::Converted(..)),
            ) = action
            {
                return message;
            }
        }
        panic!("worker did not return a Decoder completion");
    }

    #[tokio::test]
    async fn only_latest_edit_runs_after_busy_worker_and_project_switch_discards_late_results() {
        use text_editor::{Action, Edit};
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("a".repeat(INLINE + 1));
        let first = app.update(M::Decoder(Event::Apply(0, Kind::Hash, "SHA-256")));
        let id = app.decoder.running.clone().expect("hash deferred");
        for ch in ['b', 'c'] {
            let _ = app.update(M::Decoder(Event::Change(Action::Edit(Edit::Insert(ch)))));
            assert_eq!(app.decoder.running.as_ref(), Some(&id));
            assert!(app.decoder.pending.is_some());
            assert_eq!(app.decoder.stages.len(), 1);
        }
        let second = app.update(completion(first).await);
        assert_eq!(app.decoder.stages.len(), 1);
        assert!(app.decoder.pending.is_none());
        let _ = app.update(completion(second).await);
        use sha2::{Digest, Sha256};
        let expected = Sha256::digest(("bc".to_owned() + &"a".repeat(INLINE + 1)).as_bytes());
        assert_eq!(app.decoder.stages[1].bytes, &expected[..]);
        assert!(!app.decoder.busy());

        let late = app.update(M::Decoder(Event::Apply(0, Kind::Encode, "gzip")));
        app.replace(
            Project {
                decoder_input: "new".into(),
                ..Project::default()
            },
            "new.osrust".into(),
        );
        let _ = app.update(completion(late).await);
        assert_eq!(app.decoder.stages.len(), 1);
        assert_eq!(app.decoder.stages[0].bytes, b"new");
        assert!(app.project.decoder_chain.is_empty());
        assert!(!app.decoder.busy());
    }

    #[test]
    fn big_hex_dump_and_compressed_layers_complete_on_shared_workers() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        let raw = vec![255; INLINE + 1];
        app.set_decoder_bytes(raw.clone());
        assert!(app.decoder.pending.is_some());
        crate::tests::finish(&mut app, M::Ignore);
        assert!(app.project.decoder_hex);
        assert_eq!(app.project.decoder_input.len(), raw.len() * 3 - 1);
        crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Encode, "gzip")));
        crate::tests::finish(&mut app, M::Decoder(Event::Smart(1)));
        assert_eq!(app.decoder.stages[2].bytes, raw);
        assert!(!app.decoder.busy());
    }

    #[test]
    fn rust_pane_tint_is_opaque_and_only_applies_to_colored_operations() {
        let mut stage = Stage::default();
        for (ground, dark) in [(Color::WHITE, false), (Color::from_rgb8(43, 43, 43), true)] {
            stage.op = None;
            assert_eq!(stage.tint_over(ground, dark), ground);
            stage.op = Some((Kind::Hash, "SHA-256"));
            assert_eq!(stage.tint_over(ground, dark), ground);
            for name in [
                "url",
                "url escapes",
                "url double",
                "html",
                "html decimal",
                "base64",
                "base32",
                "base58",
                "ascii85",
                "quoted-printable",
                "unicode escape",
                "hex escape",
                "json string",
                "sql char",
                "ascii hex",
                "hex",
                "octal",
                "decimal",
                "binary",
                "rot13",
                "rot47",
                "reverse",
                "gzip",
                "deflate",
                "raw deflate",
                "brotli",
                "lz4",
                "lzw",
                "jwt",
                "unix timestamp",
            ] {
                stage.op = Some((Kind::Encode, name));
                let color = stage.tint_over(ground, dark);
                assert_eq!(color.a, 1.0, "{name}");
                assert_ne!(color, ground, "{name}");
            }
        }
        stage.op = Some((Kind::Encode, "base64"));
        assert_eq!(
            stage.tint_over(Color::WHITE, false),
            Color::from_rgb8(0xf5, 0xf1, 0xc3)
        );
    }

    #[test]
    fn smart_is_one_layer_and_manual_base64_failure_preserves_the_source() {
        let mut app = App::default();
        app.set_decoder_input("a%2520b".into());
        let _ = app.decoder_event(Event::Smart(0));
        assert_eq!(app.decoder.stages.len(), 2);
        assert_eq!(app.decoder.stages[1].bytes, b"a%20b");
        app.set_decoder_input("@@@".into());
        let _ = app.decoder_event(Event::Apply(0, Kind::Decode, "base64"));
        assert_eq!(app.project.decoder_input, "@@@");
        assert_eq!(app.decoder.stages[0].editor.text(), "@@@");
        assert!(app.decoder.stages[0].error.contains("base64"));
    }

    #[test]
    fn decoder_selection_menu_exposes_byte_codecs() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("selection".into());
        let _ = app.decoder_command(0, Command::SelectAll);
        let id = app.main_window;
        for (menu, item) in [
            (Menu::Decoder(0), "Convert selection"),
            (Menu::DecoderConvert(0, None), "Encode as ..."),
            (Menu::DecoderConvert(0, Some(Kind::Decode)), "base64"),
            (Menu::DecoderConvert(0, Some(Kind::Encode)), "gzip"),
            (Menu::DecoderConvert(0, Some(Kind::Hash)), "SHA-256"),
        ] {
            let _ = app.update(M::Toggle(Popup::Editor(menu)));
            assert!(
                crate::tests::TestLayout::window(&app, id).has_text(item),
                "{item}"
            );
        }
    }

    #[test]
    fn panel_exposes_all_decode_encode_extras_and_filters_case_insensitively() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        assert!(Kind::Decode.panel_items().contains(&"jwt"));
        assert!(Kind::Decode.panel_items().contains(&"unix timestamp"));
        assert!(Kind::Decode.panel_items().contains(&"form urlencoded"));
        assert!(Kind::Encode.panel_items().contains(&"sql char"));
        assert!(Kind::Encode.panel_items().contains(&"powershell b64"));
        assert!(Kind::Encode.panel_items().contains(&"url double"));

        let jwt = "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWxpY2UifQ.";
        app.set_decoder_input(jwt.into());
        crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Decode, "jwt")));
        assert!(app.decoder.stages[0].error.is_empty());
        let out = String::from_utf8_lossy(&app.decoder.stages[1].bytes);
        assert!(out.contains("alice"));
        assert!(out.contains("alg=none"));

        app.set_decoder_input("AB".into());
        crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Encode, "sql char")));
        assert_eq!(&app.decoder.stages[1].bytes, b"CHAR(65,66)");

        let _ = app.decoder_event(Event::Filter("LZ".into()));
        assert_eq!(app.decoder.filter, "LZ");
        assert!(contains_ascii_ci("lz4", &app.decoder.filter));
        assert!(contains_ascii_ci("lzw", &app.decoder.filter));
        assert!(!contains_ascii_ci("base64", &app.decoder.filter));

        // Reset input keeps the user's active codec filter.
        app.set_decoder_input("hello".into());
        assert_eq!(app.decoder.filter, "LZ");
    }

    #[test]
    fn all_decoder_toolbar_and_panel_buttons_dispatch_through_app_update() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        let id = app.main_window;

        // Verify toolbar and help popup render cleanly with every control wired.
        let layout = crate::tests::TestLayout::window(&app, id);
        assert!(layout.has_text("Smart decode"));
        assert!(layout.has_text("Clear"));
        assert!(layout.has_text("31D/39E/17H"));

        // Help button (?) opens updated DecoderHelp popup.
        let _ = app.update(M::Toggle(Popup::DecoderHelp));
        let help = crate::tests::TestLayout::window(&app, id);
        assert!(help.has_text("27 reversible codecs"));
        assert!(help.has_text("17 hashes & checksums"));
        let _ = app.update(M::Dismiss);
        assert_eq!(app.popup, None);

        // Filter input & clear-filter ("×") button route through App::update.
        let _ = app.update(M::Decoder(Event::Filter("base".into())));
        assert_eq!(app.decoder.filter, "base");
        assert!(crate::tests::TestLayout::window(&app, id).has_text("×"));
        let _ = app.update(M::Decoder(Event::Filter(String::new())));
        assert!(app.decoder.filter.is_empty());

        // Toolbar Smart decode runs through App::update including worker offload for zlib deflate.
        let deflated =
            kibo::codec::transform(kibo::codec::Codec::Deflate, true, b"hello runtime").unwrap();
        app.set_decoder_bytes(deflated);
        crate::tests::finish(&mut app, M::Decoder(Event::Smart(0)));
        assert_eq!(app.decoder.stages[0].op, Some((Kind::Decode, "deflate")));
        assert_eq!(&app.decoder.stages[1].bytes, b"hello runtime");

        // Panel Encode (lz4) & Decode (lz4) run cleanly through worker schedule.
        app.set_decoder_input("runtime-lz4".into());
        crate::tests::finish(&mut app, M::Decoder(Event::Apply(0, Kind::Encode, "lz4")));
        crate::tests::finish(&mut app, M::Decoder(Event::Apply(1, Kind::Decode, "lz4")));
        assert_eq!(&app.decoder.stages[2].bytes, b"runtime-lz4");

        // Toolbar Clear button resets input and stages.
        let _ = app.update(M::Decoder(Event::Clear));
        assert!(app.decoder.stages[0].bytes.is_empty());
        assert_eq!(app.decoder.stages.len(), 1);
    }

    #[test]
    fn convert_selection_keeps_the_surrounding_text_and_updates_the_chain() {
        use text_editor::{Action, Motion};
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("QQ==!".into());
        let _ = app.decoder_event(Event::Apply(0, Kind::Encode, "url"));
        for _ in 0..4 {
            let _ = app.decoder_event(Event::Change(Action::Select(Motion::Right)));
        }
        assert!(app.decoder.can_convert(0));
        app.popup = Some(Popup::Editor(Menu::DecoderConvert(0, Some(Kind::Decode))));
        crate::tests::finish(
            &mut app,
            M::Decoder(Event::Convert(0, Kind::Decode, "base64")),
        );
        assert_eq!(app.project.decoder_input, "A!");
        assert_eq!(app.decoder.stages[1].bytes, b"A%21");
        let _ = app.decoder_event(Event::History(false));
        assert_eq!(app.project.decoder_input, "QQ==!");
        app.set_decoder_input("@@@".into());
        let _ = app.decoder_command(0, Command::SelectAll);
        crate::tests::finish(
            &mut app,
            M::Decoder(Event::Convert(0, Kind::Decode, "base64")),
        );
        assert_eq!(app.project.decoder_input, "@@@");
        assert!(app.decoder.has_selection());
        assert!(app.decoder.stages[0].error.contains("base64"));
    }

    #[tokio::test]
    async fn selection_worker_refuses_stale_results_and_round_trips_binary_in_hex() {
        let mut app = App::default();
        app.go(Tab::Decoder, 0);
        app.set_decoder_input("a".repeat(INLINE + 1));
        let _ = app.decoder_command(0, Command::SelectAll);
        let stale = app.update(M::Decoder(Event::Convert(0, Kind::Encode, "gzip")));
        assert!(!app.decoder.can_convert(0));
        app.set_decoder_bytes(vec![255, 0, 128, 13, 10]);
        let _ = app.update(completion(stale).await);
        assert_eq!(app.project.decoder_input, "ff 00 80 0d 0a");
        for kind in [Kind::Encode, Kind::Decode] {
            let _ = app.decoder_command(0, Command::SelectAll);
            let task = app.update(M::Decoder(Event::Convert(0, kind, "brotli")));
            let _ = app.update(completion(task).await);
            assert!(app.decoder.stages[0].error.is_empty());
        }
        assert_eq!(app.decoder.stages[0].bytes, [255, 0, 128, 13, 10]);
        assert_eq!(app.project.decoder_input, "ff 00 80 0d 0a");
    }
}
