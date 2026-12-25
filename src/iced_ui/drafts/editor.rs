use super::*;
use crate::message_view::{self, Action, Matches, Mode};
use iced::widget::column;

const PAGE_BYTES: usize = 16 * 48;

#[derive(Default)]
pub(super) struct Hex {
    page: usize,
    selected: Option<usize>,
    value: String,
    error: bool,
}

impl Hex {
    pub(super) fn input(&mut self, value: String) {
        if value.len() <= 2 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.value = value;
            self.error = false;
        }
    }
}

impl App {
    pub(crate) fn is_draft_pane(&self, response: bool) -> bool {
        !response && self.tab == Tab::Repeater && !self.drafts.original && !self.socket_tab()
    }

    pub(crate) fn draft_pane_action(&mut self, action: Action) -> Task<M> {
        match action {
            Action::Find(q) => return self.draft_event(Event::Find(q)),
            Action::Next(forward) => return self.draft_event(Event::Next(forward)),
            Action::FocusSearch => return self.update(M::FindDraft),
            Action::Mode(Mode::Render) => return Task::none(),
            Action::Page(page) => {
                self.drafts.hex.page = page;
                return operation::snap_to("hex-table", operation::RelativeOffset::START);
            }
            _ => {}
        }
        let refresh = matches!(action, Action::Mode(_) | Action::BodyOnly);
        let search = matches!(action, Action::Case | Action::Regex);
        let _ = self.drafts.pane.handle(false, action);
        if refresh {
            self.load_draft_view();
        } else if search {
            self.find_draft(None);
        }
        Task::none()
    }

    // The persisted request stays untouched when switching projections.
    pub(crate) fn load_draft_view(&mut self) {
        self.drafts.pending_paste = None;
        if self.socket_tab() {
            self.restore_socket_display();
        }
        let raw = self
            .project
            .drafts
            .get(self.draft)
            .map_or("", String::as_str);
        let opt = &self.drafts.pane.options;
        let socket = self.socket_tab();
        let prefix = if opt.body_only && !socket {
            message_view::sections(raw).0.len()
        } else {
            0
        };
        self.drafts.prefix = prefix;
        self.drafts.hex = Hex::default();
        let input = &raw[prefix..];
        let (headers, body) = message_view::sections(raw);
        self.drafts.syntax = message_view::Syntax::new(headers, body, opt.body_only);
        // Editable Pretty colors the request but doesn't reformat it.
        self.editors[0] = text_editor::Content::with_text(input);
        self.find_draft(None);
    }

    pub(super) fn draft_text(&self) -> String {
        let text = self.editors[0].text();
        if self.drafts.prefix == 0 {
            return text;
        }
        let raw = self
            .project
            .drafts
            .get(self.draft)
            .map_or("", String::as_str);
        let prefix = raw.floor_char_boundary(self.drafts.prefix.min(raw.len()));
        let mut result = raw[..prefix].to_owned();
        result.push_str(&text);
        result
    }

    pub(super) fn restore_history_cursor(&mut self, cursor: text_editor::Cursor, prefix: usize) {
        let editor = &mut self.editors[0];
        if prefix == self.drafts.prefix {
            editor.move_to(cursor);
            return;
        }
        // History offsets belong to the projection visible when the edit was made.
        let raw = self
            .project
            .drafts
            .get(self.draft)
            .map_or("", String::as_str);
        let safe_prefix = raw.floor_char_boundary(prefix.min(raw.len()));
        let old: text_editor::Content = text_editor::Content::with_text(&raw[safe_prefix..]);
        let line_width =
            |row: &text_editor::Line<'_>| row.text.len() + row.ending.as_str().len().max(1);
        let translate = |pos: text_editor::Position| {
            let preceding: usize = old.lines().take(pos.line).map(|row| line_width(&row)).sum();
            let wire = prefix + preceding + pos.column;
            let mut offset = wire.saturating_sub(self.drafts.prefix);
            for (line, row) in editor.lines().enumerate() {
                let width = line_width(&row);
                if offset < width || line + 1 == editor.line_count() {
                    let column = row.text.floor_char_boundary(offset.min(row.text.len()));
                    return text_editor::Position { line, column };
                }
                offset -= width;
            }
            text_editor::Position { line: 0, column: 0 }
        };
        let position = translate(cursor.position);
        let selection = cursor.selection.map(translate).filter(|&p| p != position);
        editor.move_to(text_editor::Cursor {
            position,
            selection,
        });
    }

    pub(crate) fn find_draft(&mut self, step: Option<bool>) {
        let hex = self.drafts.pane.options.mode == Mode::Hex && !self.socket_tab();
        let encoding = self.request_encoding(self.draft);
        let pane = &mut self.drafts.pane;
        let starts = &mut self.drafts.search_starts;
        if step.is_none() && pane.query.is_empty() {
            starts.clear();
            pane.matches = Matches::default();
            return;
        }
        if let Some(forward) = step {
            self.traffic.active_response = false;
            if let Some(start) =
                pane.matches
                    .select_in_editor(&mut self.editors[0], starts, forward)
                && hex
            {
                let offset = if encoding == PayloadEncoding::Latin1 {
                    let text = self.editors[0].text();
                    text[..text.floor_char_boundary(start)].chars().count()
                } else {
                    start
                };
                self.drafts.hex.page = offset / PAGE_BYTES;
            }
        } else {
            let text = self.editors[0].text();
            pane.matches = Matches::search(
                &text,
                &pane.query,
                pane.options.case_sensitive,
                pane.options.regex,
            );
            pane.matches.index_editor(&self.editors[0], starts);
        }
    }

    pub(super) fn select_byte(&mut self, i: usize) -> Task<M> {
        if self.drafts.pane.options.mode != Mode::Hex {
            return Task::none();
        }
        let encoding = self.request_encoding(self.draft);
        let Some(&byte) = encoding.bytes(&self.project.drafts[self.draft]).get(i) else {
            return Task::none();
        };
        self.traffic.active_response = false;
        let h = &mut self.drafts.hex;
        h.selected = Some(i);
        h.error = false;
        h.value = format!("{byte:02x}");
        operation::focus("hex-byte").chain(operation::select_all("hex-byte"))
    }

    pub(super) fn apply_byte(&mut self) {
        let hex = &self.drafts.hex;
        let Some(i) = hex.selected else { return };
        let Ok(byte) = u8::from_str_radix(&hex.value, 16) else {
            return;
        };
        let encoding = self.request_encoding(self.draft);
        let mut bytes = encoding
            .bytes(&self.project.drafts[self.draft])
            .into_owned();
        let Some(slot) = bytes.get_mut(i) else { return };
        *slot = byte;
        let next = if encoding == PayloadEncoding::Latin1 {
            kibo::core::bytes::latin1(&bytes)
        } else if let Ok(text) = String::from_utf8(bytes) {
            text
        } else {
            self.drafts.hex.error = true;
            return;
        };
        let page = hex.page;
        self.store_draft_text(next, self.editors[0].cursor());
        self.load_draft_view();
        self.drafts.hex.page = page;
    }

    fn hex_grid(&self) -> View<'_> {
        let h = &self.drafts.hex;
        let encoding = self.request_encoding(self.draft);
        let text = self
            .project
            .drafts
            .get(self.draft)
            .map_or("", String::as_str);
        let split = text.floor_char_boundary(self.drafts.prefix.min(text.len()));
        let (head, visible) = text.split_at(split);
        let prefix = encoding.byte_len(head);
        let data = encoding.bytes(visible);
        let pages = data.len().div_ceil(PAGE_BYTES).max(1);
        let page = h.page.min(pages - 1);
        let start = page * PAGE_BYTES;
        let mut nav = row![].spacing(8).align_y(Center);
        if pages > 1 {
            let go = |p| M::Pane(false, Action::Page(p));
            nav = nav
                .push(link("‹", go(page.saturating_sub(1))))
                .push(label(format!("{} / {}", page + 1, pages)))
                .push(link("›", go((page + 1).min(pages - 1))));
        }
        if let Some(i) = h.selected {
            nav = nav
                .push(mono(format!("{i:08x}")))
                .push(
                    field("00", &h.value, |s| M::DraftAction(Event::HexInput(s)))
                        .id("hex-byte")
                        .width(47)
                        .on_submit(M::DraftAction(Event::ApplyByte)),
                )
                .push(btn("Apply", M::DraftAction(Event::ApplyByte)));
            if h.error {
                nav = nav.push(label("Invalid UTF-8 byte sequence").size(12));
            }
        } else {
            nav = nav.push(label(format!("{} bytes", data.len())).size(12));
        }
        let mut top = row![space().width(69)];
        for col in 0..16 {
            top = top.push(container(mono(format!("{col:x}")).size(12)).center_x(21));
        }
        let mut grid = column![paper(top, HEAD).padding([3, 0]).width(Fill)];
        let hits = &self.drafts.pane.matches;
        let active = hits.active.and_then(|i| hits.ranges.get(i)).map(|range| {
            // Search uses UTF-8 string offsets, while the grid addresses original bytes.
            let offset = |i| encoding.byte_len(&visible[..visible.floor_char_boundary(i)]);
            offset(range.start)..offset(range.end)
        });
        for (row, chunk) in data[start..data.len().min(start + PAGE_BYTES)]
            .chunks(16)
            .enumerate()
        {
            let offset = start + row * 16;
            let mut line =
                row![container(mono(format!("{:08x}", prefix + offset)).size(12)).center_x(69)]
                    .align_y(Center);
            for (col, b) in chunk.iter().enumerate() {
                let i = offset + col;
                let selected = h.selected == Some(prefix + i);
                let color = if selected {
                    ACCENT
                } else if active.as_ref().is_some_and(|r| r.contains(&i)) {
                    SELECTED
                } else {
                    CLEAR
                };
                let cell =
                    mono(format!("{b:02x}"))
                        .size(12)
                        .tone(if selected { WHITE } else { INK });
                line = line.push(
                    control(
                        container(cell).center_x(21).center_y(21),
                        M::DraftAction(Event::Byte(prefix + i)),
                        color,
                    )
                    .padding(0),
                );
            }
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if (32..127).contains(&b) {
                        char::from(b)
                    } else {
                        '.'
                    }
                })
                .collect();
            grid = grid.push(
                line.push(space().width(((16 - chunk.len()) * 21 + 8) as f32))
                    .push(mono(ascii).size(12)),
            );
        }
        column![
            scrollable(grid.width(540))
                .direction(scrollable::Direction::Both {
                    vertical: Default::default(),
                    horizontal: Default::default()
                })
                .id("hex-table")
                .height(Fill)
                .width(Fill),
            container(nav).padding([3, 7])
        ]
        .width(Fill)
        .height(Fill)
        .into()
    }

    fn numbered_input<'a>(
        &self,
        editor: iced::widget::TextEditor<'a, iced::advanced::text::highlighter::PlainText, M>,
        overlay: appearance::Overlay<'a>,
        wrap: text::Wrapping,
        syntax: Option<message_view::Syntax>,
    ) -> View<'a> {
        let size = self.settings.store.current.editor_size as f32;
        let inset = overlay.width;
        let style = overlay.style;
        let right = style.gap() + if overlay.endings { 2. + 2.5 * size } else { 0. };
        let format = match style {
            message_view::EditorStyle::Standard => appearance::format,
            message_view::EditorStyle::Repeater => appearance::draft_format,
        };
        let editor = editor
            .size(size)
            .line_height(text::LineHeight::Absolute(style.line_height(size).into()))
            .padding(iced::Padding::ZERO.left(inset + style.gap()).right(right))
            .wrapping(wrap)
            .highlight_with::<appearance::Highlight>(syntax, format);
        // Tiny-skia skips the clip mask when the editor fits exactly, even
        // for a partial row. Extend both layers one pixel under the divider.
        stack![
            iced::widget::Space::new().width(Fill).height(Fill),
            iced::widget::pin(editor).y(-1.),
            iced::widget::pin(overlay.view()).y(-1.)
        ]
        .clip(true)
        .into()
    }

    pub(crate) fn local_copy_input<'a>(
        &'a self,
        content: &'a text_editor::Content,
        raw_http: Option<&str>,
        response: bool,
        editor: iced::widget::TextEditor<'a, iced::advanced::text::highlighter::PlainText, M>,
    ) -> View<'a> {
        let (matches, starts) = self.traffic.intercept.search_highlights();
        let prefs = &self.settings.store.current;
        let options = self.intercept_options(response);
        let overlay = appearance::Overlay::new(
            content,
            prefs,
            matches,
            starts,
            options.endings,
            message_view::EditorStyle::Standard,
        );
        let side = usize::from(response);
        let wrap = if options.no_wrap {
            text::Wrapping::None
        } else {
            text::Wrapping::WordOrGlyph
        };
        let syntax = raw_http.filter(|_| prefs.highlight[side]).map(|raw| {
            let (headers, body) = message_view::sections(raw);
            message_view::Syntax::new(headers, body, false)
        });
        let editor = editor
            .id("intercept-copy")
            .font(iced::Font::MONOSPACE)
            .height(Fill);
        self.numbered_input(editor, overlay, wrap, syntax)
    }

    pub(super) fn draft_input(&self) -> View<'_> {
        let prefs = &self.settings.store.current;
        let wrap = if self.drafts.pane.options.no_wrap {
            text::Wrapping::None
        } else {
            text::Wrapping::WordOrGlyph
        };
        let content = &self.editors[0];
        let syntax = (prefs.highlight[0]
            && self.drafts.pane.options.mode == Mode::Pretty
            && !self.socket_tab())
        .then_some(self.drafts.syntax);
        let overlay = appearance::Overlay::new(
            content,
            prefs,
            &self.drafts.pane.matches,
            &self.drafts.search_starts,
            self.drafts.pane.options.endings && !self.socket_tab(),
            message_view::EditorStyle::Repeater,
        );
        let editor = editor_widget(content, 0)
            .font(overlay.style.font())
            .style(appearance::draft_style);
        let input = mouse_area(self.numbered_input(editor, overlay, wrap, syntax))
            .on_right_press(M::Toggle(Popup::Editor(crate::edit_menu::Menu::Draft)));
        if !self.drafts.pane.options.endings || self.socket_tab() {
            return input.into();
        }
        Self::with_line_endings(content, input.into())
    }

    pub(crate) fn with_line_endings<'a>(
        content: &text_editor::Content,
        input: View<'a>,
    ) -> View<'a> {
        // Keep control pictures outside the buffer so they cannot be copied into the request.
        let current = content.cursor().position.line;
        let mut preview = column![].spacing(1);
        for i in
            current.saturating_sub(1)..=(current + 1).min(content.line_count().saturating_sub(1))
        {
            if let Some(line) = content.line(i) {
                let ending = if i + 1 == content.line_count() {
                    "EOF"
                } else {
                    match line.ending.as_str() {
                        "\r\n" => "␍␊ CRLF",
                        "\r" => "␍ CR",
                        "\n\r" => "␊␍ LFCR",
                        _ => "␊ LF",
                    }
                };
                let row = row![
                    label((i + 1).to_string()).size(12).width(30),
                    mono(line.text.into_owned())
                        .size(12)
                        .wrapping(text::Wrapping::None)
                        .width(Fill),
                    bold(ending).size(12).width(72)
                ]
                .spacing(6)
                .padding([1, 5]);
                preview =
                    preview.push(paper(row, if i == current { SELECTED } else { BG }).width(Fill));
            }
        }
        column![input, hline(), preview].height(Fill).into()
    }

    pub(crate) fn draft_editor(
        &self,
        width: f32,
        layout: Layout,
        hidden: bool,
        short: bool,
    ) -> View<'_> {
        let pane = &self.drafts.pane;
        let body = if pane.options.mode == Mode::Hex {
            self.hex_grid()
        } else {
            self.draft_input()
        };
        pane.frame(false, width, layout, hidden, short, Some(body))
    }

    pub(crate) fn empty_response(&self, layout: Layout, hidden: bool, short: bool) -> View<'_> {
        let mut header = row![].spacing(8).align_y(Center);
        if matches!(layout, Layout::Single(_)) {
            header = header.push(link(
                "Request",
                M::Traffic(traffic::Event::Layout(Layout::Single(false))),
            ));
        }
        header = header.push(title("Response")).push(space().width(Fill));
        if hidden {
            header = header.push(link("Inspector", M::Traffic(traffic::Event::Inspector)));
        }
        column![
            paper(header.push(layout.picker()), BG)
                .padding([0, 14])
                .center_y(if short { 28 } else { 42 }),
            hline(),
            container(label("No response yet").tone(iced::Color::from_rgb8(107, 107, 107)))
                .center(Fill)
        ]
        .width(Fill)
        .height(Fill)
        .into()
    }
}
