//! Literal labels and an inert document preview from ui.Untrusted.
use scraper::Html;
use std::borrow::Cow;

/// Keep the legacy prefix guard for strings shared with HTML-aware controls.
pub fn text(s: &str) -> Cow<'_, str> {
    if s.get(..6)
        .is_some_and(|start| start.eq_ignore_ascii_case("<html>"))
    {
        Cow::Owned(format!(" {s}"))
    } else {
        Cow::Borrowed(s)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Style {
    pub strong: bool,
    pub italic: bool,
    pub code: bool,
    pub heading: bool,
    pub pre: bool,
    pub underline: bool,
}
#[derive(Default)]
pub struct Document {
    words: String,
    spans: Vec<(std::ops::Range<usize>, Style)>,
    gap: Option<char>,
}
impl Document {
    pub fn words(&self) -> &str {
        &self.words
    }
    pub fn spans(&self) -> impl Iterator<Item = (&str, Style)> {
        self.spans
            .iter()
            .map(|(range, style)| (&self.words[range.clone()], *style))
    }
    fn newline(&mut self) {
        self.gap = Some('\n');
    }
    fn append(&mut self, s: &str, style: Style) {
        let start = self.words.len();
        for c in s.chars() {
            if !style.pre && c.is_ascii_whitespace() {
                self.gap.get_or_insert(' ');
                continue;
            }
            if let Some(gap) = self.gap.take() {
                if !self.words.is_empty() && !self.words.ends_with('\n') {
                    self.words.push(gap);
                }
            }
            self.words.push(c);
        }
        if start == self.words.len() {
            return;
        }
        if let Some((end, previous)) = self.spans.last_mut() {
            if *previous == style {
                end.end = self.words.len();
                return;
            }
        }
        self.spans.push((start..self.words.len(), style));
    }

    /// Convert an already-decoded document into text and formatting flags.
    /// The resulting value cannot represent a URL action, embedded view, form, style sheet or image.
    pub fn parse(source: &str) -> Self {
        let parsed = Html::parse_document(source);
        let mut out = Self::default();
        // Explicit stack so nested markup cannot exhaust the renderer's call stack.
        let mut stack = vec![(parsed.tree.root(), Style::default(), false)];
        while let Some((node, mut style, closing)) = stack.pop() {
            if closing {
                out.newline();
                continue;
            }
            if let Some(content) = node.value().as_text() {
                out.append(content, style);
                continue;
            }
            if let Some(element) = node.value().as_element() {
                let name = element.name();
                if matches!(
                    name,
                    "head"
                        | "script"
                        | "style"
                        | "noscript"
                        | "img"
                        | "picture"
                        | "iframe"
                        | "frame"
                        | "frameset"
                        | "object"
                        | "applet"
                        | "embed"
                        | "input"
                        | "template"
                        | "audio"
                        | "video"
                        | "svg"
                        | "canvas"
                        | "link"
                        | "meta"
                ) || element.attr("hidden").is_some()
                {
                    continue;
                }
                if name == "br" || name == "hr" {
                    out.newline();
                    continue;
                }
                if matches!(
                    name,
                    "p" | "div"
                        | "li"
                        | "pre"
                        | "ul"
                        | "ol"
                        | "section"
                        | "article"
                        | "blockquote"
                        | "table"
                        | "tr"
                        | "header"
                        | "footer"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                ) {
                    out.newline();
                    stack.push((node, style, true));
                }
                match name {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => style.heading = true,
                    "strong" | "b" | "th" => style.strong = true,
                    "i" | "em" => style.italic = true,
                    "pre" => {
                        style.code = true;
                        style.pre = true;
                    }
                    "code" | "kbd" | "samp" => style.code = true,
                    "u" | "a" => style.underline = true,
                    _ => {}
                }
                if matches!(name, "td" | "th") {
                    out.gap.get_or_insert(' ');
                }
            }
            stack.extend(node.children().rev().map(|child| (child, style, false)));
        }
        out
    }
}
/// Opt in explicitly for application-authored formatted labels.
pub fn markup(source: &'static str) -> Document {
    Document::parse(source)
}
