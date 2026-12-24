//! Presentation of saved message text. All offsets are UTF-8 byte indices in
//! the displayed string. Copy, exports and drafts still use the original entry.
use super::{Mode, Options};
use iced::Color;
use kibo::pretty_print;
use regex::{Regex, RegexBuilder};
use std::{fmt::Write, ops::Range, sync::LazyLock};

pub const MAX_HITS: usize = 4096;
const MAX_TEXT: usize = 512 * 1024;
const MAX_LINES: usize = 64 * 1024;
pub(crate) fn standard_ink(color: Color, dark: bool) -> Color {
    // Standard panes keep their existing single colour for JSON literals.
    let color = if color == BOOLEAN || color == NULL {
        NUMBER
    } else {
        color
    };
    if !dark {
        return color;
    }
    for (light, dark) in [
        (NAME, (209, 232, 249)),
        (PARAM, (187, 205, 255)),
        (VALUE, (165, 195, 91)),
        (STRING, (233, 192, 99)),
        (NUMBER, (165, 195, 91)),
        (TAG, (187, 205, 255)),
        (KEYWORD, (212, 181, 255)),
        (COMMENT, (148, 141, 130)),
        (FUNC, (130, 207, 255)),
        (REGEX, (242, 139, 130)),
        (SINK, (251, 191, 36)),
    ] {
        if color == light {
            return Color::from_rgb8(dark.0, dark.1, dark.2);
        }
    }
    Color::from_rgb8(186, 186, 186)
}
pub(crate) const NAME: Color = Color::from_rgb8(0, 0, 117);
pub(crate) const PARAM: Color = Color::from_rgb8(0, 0, 192);
pub(crate) const VALUE: Color = Color::from_rgb8(160, 16, 16);
const STRING: Color = Color::from_rgb8(0, 90, 0);
const NUMBER: Color = Color::from_rgb8(11, 114, 133);
const BOOLEAN: Color = Color::from_rgb8(107, 33, 168);
const NULL: Color = Color::from_rgb8(159, 18, 57);
const TAG: Color = Color::from_rgb8(176, 0, 192);
const KEYWORD: Color = Color::from_rgb8(94, 58, 140);
const COMMENT: Color = Color::from_rgb8(112, 106, 98);
const FUNC: Color = Color::from_rgb8(11, 53, 122);
const REGEX: Color = Color::from_rgb8(180, 35, 24);
const SINK: Color = Color::from_rgb8(180, 83, 9);

// Translate the existing syntax colours at paint time, keeping the stored
// spans independent of the current theme and editor.
pub(crate) fn repeater_ink(color: Color, dark: bool) -> Color {
    let (light, night) = if color == NAME || color == PARAM {
        (0x0b357a, 0x69e69c)
    } else if color == STRING {
        (0x006657, 0x8edcff)
    } else if color == NUMBER {
        (0x994000, 0xffc478)
    } else if color == BOOLEAN {
        (0x6b21a8, 0xd8b4fe)
    } else if color == NULL {
        (0x9f1239, 0xffa4bd)
    } else if color == TAG {
        (0x76528e, 0xcdb1eb)
    } else if color == KEYWORD {
        (0x5e3a8c, 0xd4b5ff)
    } else if color == COMMENT {
        (0x706a62, 0x948d82)
    } else if color == FUNC {
        (0x0b5394, 0x82cfff)
    } else if color == REGEX {
        (0xb42318, 0xf28b82)
    } else if color == SINK {
        (0xb45309, 0xfbbf24)
    } else {
        // Header values have no separate span. Use the same ink for VALUE
        // spans (query, cookie and form values) and unmarked editor text.
        (0x000000, 0xfffaf0)
    };
    let rgb: u32 = if dark { night } else { light };
    Color::from_rgb8((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

#[derive(Default)]
pub(super) struct Document {
    pub text: String,
    pub header_end: usize,
    pub matching_headers: usize,
    table: bool,
    pub decoded_charset: Option<String>,
    pub lines: Vec<DisplayLine>,
    source_lines: Option<Vec<usize>>,
    pub highest_number: usize,
    pub widest: usize,
    pub widest_name: usize,
    pub truncated: bool,
    pub colors: Vec<(Range<usize>, Color)>,
    pub rendered: Vec<(Range<usize>, super::render::Style)>,
}

pub(super) struct DisplayLine {
    pub range: Range<usize>,
    pub number: Option<usize>,
}

pub(super) fn display_columns(c: char) -> usize {
    match c {
        '\t' => 4,
        '\u{2e80}'.. => 2,
        _ => 1,
    }
}

/// Byte boundary after the given number of logical lines, including their
/// actual line endings. A partial final header line still belongs to the head.
pub(crate) fn header_prefix_len(text: &str, lines: usize) -> usize {
    if lines == 0 {
        return 0;
    }
    text.match_indices('\n')
        .nth(lines - 1)
        .map_or(text.len(), |(at, _)| at + 1)
}

pub(crate) fn sections(raw: &str) -> (&str, &str) {
    let crlf = raw.find("\r\n\r\n").map(|i| i + 4);
    if let Some(i) = raw[..crlf.unwrap_or(raw.len())].find("\n\n") {
        raw.split_at(i + 2)
    } else if let Some(end) = crlf {
        raw.split_at(end)
    } else if raw.starts_with("HTTP/") || raw.lines().next().is_some_and(|s| s.contains(" HTTP/")) {
        (raw, "")
    } else {
        ("", raw)
    }
}

pub(crate) fn pretty(raw: &str) -> String {
    let (headers, _) = sections(raw);
    if headers.is_empty() {
        return formatted_body(raw);
    }
    pretty_print::message(raw, content_type(headers)).into_owned()
}

fn content_type(headers: &str) -> &str {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("Content-Type"))
        .map_or("", |(_, value)| value.trim())
}

pub(super) fn compressed(headers: &str) -> bool {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(key, value)| {
            key.eq_ignore_ascii_case("Content-Encoding")
                && !value.trim().eq_ignore_ascii_case("identity")
        })
}

pub(crate) fn entity_charset(headers: &str) -> Option<String> {
    if compressed(headers) {
        return None;
    }
    kibo::core::http_message::content_charset(content_type(headers))
}

/// Decode only the HTTP entity. Headers and the stored byte view stay intact,
/// including when the body uses a multibyte encoding such as UTF-16.
pub(super) fn decoded_http(
    raw: &str,
    limit: usize,
    encoding: super::PayloadEncoding,
    settings: &super::BodyCharset,
) -> Option<(String, String, bool)> {
    if encoding == super::PayloadEncoding::Utf8 && settings.mode == super::CharsetMode::Auto {
        return None;
    }
    let (headers, body) = sections(raw);
    if headers.is_empty() || body.is_empty() || headers.len() > limit {
        return None;
    }
    let prefix = &body[..body.floor_char_boundary(limit)];
    let (codec, text) = settings.open(headers, prefix, encoding)?;
    if settings.mode == super::CharsetMode::Auto && text == prefix {
        return None;
    }
    Some((
        format!("{headers}{text}"),
        codec.label().to_owned(),
        prefix.len() < body.len(),
    ))
}

fn formatted_body(body: &str) -> String {
    pretty_print::format_body(body, "").into_owned()
}

fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 5);
    for (i, chunk) in bytes.chunks(16).enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{:08x}  ", i * 16);
        for j in 0..16 {
            if let Some(b) = chunk.get(j) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push(' ');
        for &b in chunk {
            out.push(if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            });
        }
    }
    out
}

impl Document {
    #[cfg(test)]
    pub fn new(raw: &str, options: &Options) -> Self {
        Self::build(raw, options, None)
    }

    pub fn build(raw: &str, options: &Options, encoding: Option<super::PayloadEncoding>) -> Self {
        Self::build_encoded(
            raw,
            options,
            encoding.unwrap_or_default(),
            encoding.is_some(),
            None,
        )
    }

    pub(super) fn build_encoded(
        raw: &str,
        options: &Options,
        encoding: super::PayloadEncoding,
        frame: bool,
        filter: Option<(&kibo::core::header_visibility::HeaderVisibility, bool)>,
    ) -> Self {
        let (mut doc, syntax) = Self::uncolored(raw, options, encoding, frame, filter);
        doc.highlight(syntax, || false);
        doc
    }

    pub(super) fn uncolored(
        raw: &str,
        options: &Options,
        encoding: super::PayloadEncoding,
        frame: bool,
        filter: Option<(&kibo::core::header_visibility::HeaderVisibility, bool)>,
    ) -> (Self, Option<Syntax>) {
        let decoded = if !frame && options.mode != Mode::Hex {
            decoded_http(raw, MAX_TEXT, encoding, &options.body_charset)
        } else {
            None
        };
        let (raw, decoded_charset, clipped) = match &decoded {
            Some((text, charset, clipped)) => (text.as_str(), Some(charset.clone()), *clipped),
            None => (raw, None, false),
        };
        let (headers, body) = if frame { ("", raw) } else { sections(raw) };
        let table = options.mode.table();
        let body_only = frame || (options.body_only && !table) || options.mode == Mode::Render;
        let input = if body_only { body } else { raw };
        let limit = if options.mode == Mode::Hex {
            // A truncated Base64 preview must still end on a complete quartet.
            MAX_TEXT / 5 / 4 * 4
        } else {
            MAX_TEXT
        };
        let bounded = &input[..input.floor_char_boundary(limit)];
        let mut truncated = clipped || input.len() > bounded.len();
        let mut rendered = Vec::new();
        let mut text = match options.mode {
            Mode::Raw => bounded.to_owned(),
            Mode::Pretty if truncated => bounded.to_owned(),
            Mode::Pretty if frame => formatted_body(bounded),
            Mode::Pretty if body_only => {
                pretty_print::format_body(body, content_type(headers)).into_owned()
            }
            Mode::Pretty => pretty(raw),
            // Never parse a clipped HTML fragment or insert UI notices into
            // the searchable text of a response.
            Mode::Render if truncated || bounded.trim().is_empty() => String::new(),
            Mode::Render => {
                let html = headers.lines().any(|s| {
                    s.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("content-type")
                            && v.to_ascii_lowercase().contains("html")
                    })
                });
                if html || bounded.trim_start().starts_with('<') {
                    let page = super::render::render(bounded);
                    rendered = page.runs;
                    page.text
                } else {
                    formatted_body(bounded)
                }
            }
            Mode::Hex => hex_dump(&encoding.bytes(bounded)),
            mode => super::parts::field_text(mode, bounded),
        };
        // Keep original source numbers before visible CR/LF symbols are inserted.
        let mut source_lines = if options.mode == Mode::Pretty
            && !truncated
            && text.len() <= MAX_TEXT
            && text != input
        {
            pretty_print::source_lines(input, &text)
        } else {
            None
        };
        // Format and decode with the complete headers first. Only the display
        // copy is folded. Keep the source gutter and syntax offsets aligned.
        let mut matching_headers = 0;
        let mut removed = 0;
        if options.mode == Mode::Pretty
            && !body_only
            && let Some((settings, reveal)) = filter
        {
            let (count, skip) = settings.hidden_lines(&headers[..headers.len().min(bounded.len())]);
            matching_headers = count;
            if !reveal && count > 0 {
                removed = skip.len();
                let mut hidden = skip.into_iter().peekable();
                let mut visible = String::with_capacity(text.len());
                let mut numbers = Vec::new();
                let mut first_kept = true;
                for (index, line) in text.split('\n').enumerate() {
                    if hidden.next_if_eq(&index).is_some() {
                        continue;
                    }
                    if !first_kept {
                        visible.push('\n');
                    }
                    first_kept = false;
                    visible.push_str(line);
                    numbers.push(
                        source_lines
                            .as_ref()
                            .and_then(|v| v.get(index))
                            .copied()
                            .unwrap_or(index + 1),
                    );
                }
                source_lines = Some(numbers);
                text = visible;
            }
        }
        if !matches!(options.mode, Mode::Hex | Mode::Render) && !table {
            if options.endings {
                text = text.replace('\r', "␍").replace('\n', "␊\n");
            } else {
                text = text.replace("\r\n", "\n");
            }
        }
        let limit = text
            .match_indices('\n')
            .nth(MAX_LINES - 1)
            .map_or(MAX_TEXT, |(i, _)| i.min(MAX_TEXT));
        truncated |= text.len() > limit;
        text.truncate(text.floor_char_boundary(limit));
        let rows = text.bytes().filter(|&c| c == b'\n').count() + 1;
        let highest_number = source_lines.as_ref().map_or(rows, |lines| {
            lines.iter().take(rows).copied().max().unwrap_or(1)
        });
        // Use the displayed lines after folding and CR/LF rendering. Wrapped
        // screen rows do not change the selection offsets in this string.
        let header_end = match options.mode {
            Mode::Pretty | Mode::Raw if !body_only => {
                header_prefix_len(&text, headers.lines().count().saturating_sub(removed))
            }
            Mode::Headers | Mode::Attributes | Mode::Cookies | Mode::Query | Mode::Hex => {
                text.len()
            }
            _ => 0,
        };
        let doc = Self {
            text,
            header_end,
            matching_headers,
            rendered,
            table,
            decoded_charset,
            source_lines,
            highest_number,
            truncated,
            ..Self::default()
        };
        let syntax = (options.mode == Mode::Pretty).then(|| {
            let mut syntax = Syntax::new(headers, body, body_only);
            syntax.headers = syntax.headers.saturating_sub(removed);
            syntax
        });
        (doc, syntax)
    }

    pub(super) fn highlight(&mut self, syntax: Option<Syntax>, cancelled: impl Fn() -> bool) {
        let Some(syntax) = syntax else { return };
        self.colors = syntax.highlight_lines(&self.text, 0, 0, cancelled);
    }

    pub fn reflow(&mut self, columns: usize) {
        self.lines.clear();
        self.widest = 0;
        self.widest_name = 0;
        if self.text.is_empty() {
            return;
        }
        let mut start = 0;
        for (i, line) in self.text.split('\n').enumerate() {
            let mut number = self.source_lines.as_ref().map_or(Some(i + 1), |source| {
                source.get(i).copied().filter(|n| *n != 0)
            });
            let mut offset = 0;
            let mut used = 0;
            // The name column is fixed. Only count value characters when
            // wrapping, keeping the name on the first visual row.
            let prefix = if self.table
                && let Some((name, _)) = line.split_once('\t')
            {
                self.widest_name = self
                    .widest_name
                    .max(name.chars().map(display_columns).sum());
                name.len() + 1
            } else {
                0
            };
            for (byte, c) in line[prefix..].char_indices() {
                let byte = byte + prefix;
                if used >= columns || byte - offset >= 8192 {
                    self.widest = self.widest.max(used);
                    self.lines.push(DisplayLine {
                        range: start + offset..start + byte,
                        number: number.take(),
                    });
                    offset = byte;
                    used = 0;
                }
                used += display_columns(c);
            }
            self.widest = self.widest.max(used);
            self.lines.push(DisplayLine {
                range: start + offset..start + line.len(),
                number,
            });
            start += line.len() + 1;
        }
    }
}
#[derive(Default, Clone, Copy, PartialEq)]
pub(crate) struct Syntax {
    headers: usize,
    form: bool,
    javascript: bool,
    body: Option<char>,
}

#[derive(Default)]
struct JsState {
    in_block_comment: bool,
    in_template: bool,
    template_braces: Vec<usize>,
    allow_regex: bool,
}

impl JsState {
    fn new() -> Self {
        Self {
            allow_regex: true,
            ..Self::default()
        }
    }

    fn highlight_line(
        &mut self,
        line: &str,
        base: usize,
        colors: &mut Vec<(Range<usize>, Color)>,
        cancelled: &impl Fn() -> bool,
    ) {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        let mut emitted = 0usize;

        while i < len {
            if emitted != 0 && emitted % 256 == 0 && cancelled() {
                return;
            }

            if self.in_block_comment {
                let start = i;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 < len {
                    i += 2;
                    self.in_block_comment = false;
                } else {
                    i = len;
                }
                if i > start {
                    colors.push((base + start..base + i, COMMENT));
                    emitted += 1;
                }
                continue;
            }

            if self.in_template {
                let start = i;
                while i < len {
                    match bytes[i] {
                        b'\\' if i + 1 < len => {
                            let step = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                            i += 1 + step;
                        }
                        b'`' => {
                            i += 1;
                            self.in_template = false;
                            self.allow_regex = false;
                            break;
                        }
                        b'$' if i + 1 < len && bytes[i + 1] == b'{' => {
                            if i > start {
                                colors.push((base + start..base + i, STRING));
                                emitted += 1;
                            }
                            i += 2;
                            self.in_template = false;
                            self.template_braces.push(0);
                            self.allow_regex = true;
                            break;
                        }
                        _ => {
                            i += line[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    }
                }
                if self.in_template && i > start {
                    colors.push((base + start..base + i, STRING));
                    emitted += 1;
                } else if !self.in_template
                    && i > start
                    && bytes.get(i - 1) == Some(&b'`')
                    && !(i >= 2 && bytes[i - 2] == b'\\')
                {
                    colors.push((base + start..base + i, STRING));
                    emitted += 1;
                }
                continue;
            }

            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }

            // Line comment
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                colors.push((base + i..base + len, COMMENT));
                break;
            }

            // Block comment
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                let start = i;
                i += 2;
                let mut closed = false;
                while i + 1 < len {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    i = len;
                    self.in_block_comment = true;
                }
                colors.push((base + start..base + i, COMMENT));
                emitted += 1;
                continue;
            }

            // Regex literal
            if b == b'/' && self.allow_regex {
                let start = i;
                i += 1;
                let mut in_class = false;
                while i < len {
                    match bytes[i] {
                        b'\\' if i + 1 < len => {
                            let step = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                            i += 1 + step;
                        }
                        b'[' => {
                            in_class = true;
                            i += 1;
                        }
                        b']' => {
                            in_class = false;
                            i += 1;
                        }
                        b'/' if !in_class => {
                            i += 1;
                            break;
                        }
                        _ => {
                            i += line[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    }
                }
                while i < len && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                colors.push((base + start..base + i, REGEX));
                self.allow_regex = false;
                emitted += 1;
                continue;
            }

            // Single/double quoted string
            if b == b'\'' || b == b'"' {
                let quote = b;
                let start = i;
                i += 1;
                while i < len {
                    match bytes[i] {
                        b'\\' if i + 1 < len => {
                            let step = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                            i += 1 + step;
                        }
                        ch if ch == quote => {
                            i += 1;
                            break;
                        }
                        _ => {
                            i += line[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    }
                }
                colors.push((base + start..base + i, STRING));
                self.allow_regex = false;
                emitted += 1;
                continue;
            }

            // Template literal start
            if b == b'`' {
                let start = i;
                i += 1;
                self.in_template = true;
                while i < len {
                    match bytes[i] {
                        b'\\' if i + 1 < len => {
                            let step = line[i + 1..].chars().next().map_or(1, char::len_utf8);
                            i += 1 + step;
                        }
                        b'`' => {
                            i += 1;
                            self.in_template = false;
                            self.allow_regex = false;
                            break;
                        }
                        b'$' if i + 1 < len && bytes[i + 1] == b'{' => {
                            colors.push((base + start..base + i, STRING));
                            emitted += 1;
                            i += 2;
                            self.in_template = false;
                            self.template_braces.push(0);
                            self.allow_regex = true;
                            break;
                        }
                        _ => {
                            i += line[i..].chars().next().map_or(1, char::len_utf8);
                        }
                    }
                }
                if self.in_template {
                    colors.push((base + start..base + i, STRING));
                    emitted += 1;
                } else if !self.in_template && i > start && bytes.get(i - 1) == Some(&b'`') {
                    colors.push((base + start..base + i, STRING));
                    emitted += 1;
                }
                continue;
            }

            // Number literal
            if b.is_ascii_digit() {
                let start = i;
                if b == b'0' && i + 1 < len && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B' | b'o' | b'O') {
                    i += 2;
                    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                } else {
                    while i < len && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'.' | b'_')) {
                        i += 1;
                    }
                    if i < len && matches!(bytes[i], b'e' | b'E') {
                        i += 1;
                        if i < len && matches!(bytes[i], b'+' | b'-') {
                            i += 1;
                        }
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    }
                    if i < len && bytes[i] == b'n' {
                        i += 1;
                    }
                }
                colors.push((base + start..base + i, NUMBER));
                self.allow_regex = false;
                emitted += 1;
                continue;
            }

            // Identifier / Keyword / Sink / Function call
            if b.is_ascii_alphabetic() || matches!(b, b'_' | b'$') {
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$')) {
                    i += 1;
                }
                let word = &line[start..i];
                let mut look = i;
                while look < len && matches!(bytes[look], b' ' | b'\t') {
                    look += 1;
                }
                let is_call = bytes.get(look) == Some(&b'(');
                let color = if is_js_sink(word) {
                    Some(SINK)
                } else if matches!(word, "true" | "false") {
                    Some(BOOLEAN)
                } else if matches!(word, "null" | "undefined" | "NaN" | "Infinity") {
                    Some(NULL)
                } else if is_js_keyword(word) {
                    Some(KEYWORD)
                } else if is_call {
                    Some(FUNC)
                } else {
                    None
                };
                if let Some(c) = color {
                    colors.push((base + start..base + i, c));
                    emitted += 1;
                }
                self.allow_regex = matches!(
                    word,
                    "return"
                        | "throw"
                        | "case"
                        | "in"
                        | "of"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "new"
                        | "yield"
                        | "await"
                        | "else"
                        | "do"
                        | "export"
                );
                continue;
            }

            // Template expression brace tracking
            if b == b'{' {
                if let Some(depth) = self.template_braces.last_mut() {
                    *depth += 1;
                }
                self.allow_regex = true;
            } else if b == b'}' {
                if let Some(depth) = self.template_braces.last_mut() {
                    if *depth == 0 {
                        self.template_braces.pop();
                        self.in_template = true;
                    } else {
                        *depth -= 1;
                    }
                }
                self.allow_regex = true;
            } else {
                self.allow_regex = matches!(
                    b,
                    b'(' | b'[' | b',' | b':' | b';' | b'=' | b'!' | b'<' | b'>' | b'+' | b'-'
                        | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'~' | b'?'
                );
            }
            i += line[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
}

fn is_js_keyword(word: &str) -> bool {
    matches!(
        word,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "export"
            | "extends"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "let"
            | "new"
            | "of"
            | "return"
            | "static"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "async"
            | "await"
            | "from"
            | "as"
            | "get"
            | "set"
    )
}

fn is_non_js_script_tag(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.contains("ld+json")
        || lower.contains("application/json")
        || lower.contains("importmap")
        || lower.contains("speculationrules")
}

fn is_js_sink(word: &str) -> bool {
    matches!(
        word,
        "eval"
            | "Function"
            | "innerHTML"
            | "outerHTML"
            | "insertAdjacentHTML"
            | "dangerouslySetInnerHTML"
            | "postMessage"
            | "localStorage"
            | "sessionStorage"
            | "fetch"
            | "XMLHttpRequest"
            | "atob"
            | "btoa"
            | "setTimeout"
            | "setInterval"
    )
}

impl Syntax {
    // Only split between complete lines. All offsets and header line numbers
    // must refer to the original display text, even in the last chunk.
    pub(super) fn chunks(&self, text: &str, workers: usize) -> Vec<(Range<usize>, usize)> {
        const MIN_BYTES: usize = 64 * 1024;
        let count = workers.min(text.len() / MIN_BYTES);
        if count < 2 || self.javascript || self.form || !matches!(self.body, Some('[' | '{' | '<')) {
            return Vec::new();
        }
        if self.body == Some('<')
            && text
                .as_bytes()
                .windows(7)
                .any(|w| w.eq_ignore_ascii_case(b"<script"))
        {
            return Vec::new();
        }
        let target = text.len().div_ceil(count);
        let mut chunks = Vec::with_capacity(count);
        let (mut start, mut first_line) = (0, 0);
        for (line, (at, _)) in text.match_indices('\n').enumerate() {
            let end = at + 1;
            if text.len() - end < MIN_BYTES {
                break;
            }
            if end - start >= target {
                chunks.push((start..end, first_line));
                start = end;
                first_line = line + 1;
            }
        }
        if start != 0 {
            chunks.push((start..text.len(), first_line));
        }
        chunks
    }

    pub(super) fn highlight_lines(
        &self,
        text: &str,
        mut start: usize,
        first_line: usize,
        cancelled: impl Fn() -> bool,
    ) -> Vec<(Range<usize>, Color)> {
        let mut colors = Vec::new();
        let mut js = JsState::new();
        let mut in_script = false;
        for (i, line) in text.split_terminator('\n').enumerate() {
            if i % 64 == 0 && cancelled() {
                break;
            }
            let line_idx = first_line + i;
            let clean = line.trim_end_matches(['␍', '␊', '\r']);
            if self.javascript && line_idx >= self.headers {
                js.highlight_line(clean, start, &mut colors, &cancelled);
            } else if in_script && line_idx >= self.headers {
                let trimmed = clean.trim_start();
                if trimmed
                    .as_bytes()
                    .get(..8)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"</script"))
                {
                    in_script = false;
                    self.color_line_until(line_idx, line, start, &mut colors, &cancelled);
                } else {
                    js.highlight_line(clean, start, &mut colors, &cancelled);
                }
            } else {
                self.color_line_until(line_idx, line, start, &mut colors, &cancelled);
                if self.body == Some('<') && line_idx >= self.headers {
                    let trimmed = clean.trim_start();
                    if trimmed
                        .as_bytes()
                        .get(..7)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"<script"))
                        && !trimmed
                            .as_bytes()
                            .windows(9)
                            .any(|w| w.eq_ignore_ascii_case(b"</script>"))
                        && !trimmed.ends_with("/>")
                        && !is_non_js_script_tag(trimmed)
                    {
                        in_script = true;
                        js = JsState::new();
                    }
                }
            }
            start += line.len() + 1;
        }
        colors
    }

    pub(crate) fn new(headers: &str, body: &str, body_only: bool) -> Self {
        let ct = content_type(headers);
        Self {
            headers: if body_only {
                0
            } else {
                headers.lines().count()
            },
            form: ct.split(';').next().is_some_and(|mime| {
                mime.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            }),
            javascript: pretty_print::is_javascript_mime(ct),
            body: body.trim_start().chars().next(),
        }
    }

    pub(crate) fn color_line(
        &self,
        i: usize,
        display: &str,
        start: usize,
        colors: &mut Vec<(Range<usize>, Color)>,
    ) {
        self.color_line_until(i, display, start, colors, &|| false);
    }

    fn color_line_until(
        &self,
        i: usize,
        display: &str,
        start: usize,
        colors: &mut Vec<(Range<usize>, Color)>,
        cancelled: &impl Fn() -> bool,
    ) {
        static MARKUP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"<!--.*?-->|<![^>]*>|</?[A-Za-z][\w:-]*|/?>|[\w:-]+=["'][^"']*["']"#)
                .unwrap()
        });
        static JSON: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#""(?:[^"\\]|\\.)*"|-?\b\d+(?:\.\d+)?(?:[eE][-+]?\d+)?\b|\b(?:true|false|null)\b"#,
            )
            .unwrap()
        });
        let line = display.trim_end_matches(['␍', '␊', '\r']);
        if i < self.headers {
            if i == 0 {
                if !line.starts_with("HTTP/")
                    && let Some((path, rest)) = line.split_once('?')
                {
                    let query = rest.split(' ').next().unwrap_or("");
                    color_pairs(colors, query, start + path.len() + 1, '&');
                }
            } else if let Some((key, value)) = line.split_once(':') {
                colors.push((start..start + key.len(), NAME));
                if key.eq_ignore_ascii_case("Cookie") {
                    color_pairs(colors, value, start + key.len() + 1, ';');
                }
            }
        } else if self.form {
            color_pairs(colors, line, start, '&');
        } else if self.javascript {
            JsState::new().highlight_line(line, start, colors, cancelled);
        } else {
            match self.body {
                Some('<') => {
                    for (index, m) in MARKUP.find_iter(line).enumerate() {
                        if index != 0 && index % 256 == 0 && cancelled() {
                            return;
                        }
                        let range = start + m.start()..start + m.end();
                        if m.as_str().starts_with("<!") {
                            colors.push((range, STRING));
                        } else if let Some((attr, _)) = m.as_str().split_once('=') {
                            colors.push((range.start..range.start + attr.len(), PARAM));
                            let val_start = range.start + attr.len() + 2;
                            let val_end = range.end.saturating_sub(1);
                            if val_start < val_end {
                                colors.push((val_start..val_end, VALUE));
                            }
                        } else {
                            colors.push((range, TAG));
                        }
                    }
                }
                Some('[' | '{') => {
                    // A minified document can occupy a single logical line.
                    for (index, m) in JSON.find_iter(line).enumerate() {
                        if index != 0 && index % 256 == 0 && cancelled() {
                            return;
                        }
                        let color = match m.as_str() {
                            "true" | "false" => BOOLEAN,
                            "null" => NULL,
                            s if s.starts_with('"') => {
                                if line[m.end()..].trim_start().starts_with(':') {
                                    NAME
                                } else {
                                    STRING
                                }
                            }
                            _ => NUMBER,
                        };
                        colors.push((start + m.start()..start + m.end(), color));
                    }
                }
                _ => {}
            }
        }
    }
}

fn color_pairs(
    colors: &mut Vec<(Range<usize>, Color)>,
    text: &str,
    mut offset: usize,
    delimiter: char,
) {
    for part in text.split(delimiter) {
        let pair = part.trim();
        let start = offset + part.len() - part.trim_start().len();
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !key.is_empty() {
            colors.push((start..start + key.len(), PARAM));
        }
        if !value.is_empty() {
            colors.push((start + key.len() + 1..start + pair.len(), VALUE));
        }
        offset += part.len() + delimiter.len_utf8();
    }
}

#[derive(Default)]
pub(crate) struct Matches {
    pub ranges: Vec<Range<usize>>,
    pub invalid: bool,
    pub capped: bool,
    pub active: Option<usize>,
}

impl Matches {
    /// Offsets in the original byte array, including matches spanning grid rows.
    pub(crate) fn search_hex(bytes: &[u8], query: &str) -> Self {
        let mut hits = Self::default();
        let digits: Vec<_> = query.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if digits.is_empty() {
            return hits;
        }
        let Ok(pattern) = hex::decode(digits) else {
            hits.invalid = true;
            return hits;
        };
        for (offset, window) in bytes.windows(pattern.len()).enumerate() {
            if window != pattern.as_slice() {
                continue;
            }
            if hits.ranges.len() == MAX_HITS {
                hits.capped = true;
                break;
            }
            hits.ranges.push(offset..offset + pattern.len());
        }
        hits
    }

    pub fn search(text: &str, q: &str, case_sensitive: bool, regex: bool) -> Self {
        let mut hits = Self::default();
        if q.is_empty() {
            return hits;
        }
        let pattern = if regex {
            q.to_owned()
        } else {
            regex::escape(q)
        };
        let Ok(re) = RegexBuilder::new(&pattern)
            .case_insensitive(!case_sensitive)
            .size_limit(1 << 20)
            .build()
        else {
            hits.invalid = true;
            return hits;
        };
        let mut cursor = 0;
        while cursor < text.len() {
            let Some(m) = re.find_at(text, cursor) else {
                break;
            };
            if !m.is_empty() {
                if hits.ranges.len() == MAX_HITS {
                    hits.capped = true;
                    break;
                }
                hits.ranges.push(m.range());
            }
            // Literal search in the Swing editor includes overlapping occurrences.
            if !regex || m.is_empty() {
                if m.start() == text.len() {
                    break;
                }
                cursor = text.ceil_char_boundary(m.start() + 1);
            } else {
                cursor = m.end();
            }
        }
        hits
    }

    pub fn step(&mut self, forward: bool) -> Option<usize> {
        let count = self.ranges.len();
        if count == 0 {
            return None;
        }
        let i = match (self.active, forward) {
            (None, true) => 0,
            (None, false) => count - 1,
            (Some(i), true) => (i + 1) % count,
            (Some(i), false) => (i + count - 1) % count,
        };
        self.active = Some(i);
        Some(self.ranges[i].start)
    }
}
