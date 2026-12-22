//! Offline HTML presentation. Only visible text and its typography reach Iced.
//! Keep ranges in the same UTF-8 buffer used for search and selection.
use ego_tree::iter::Edge;
use scraper::{Html, Node};
use std::ops::Range;

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) struct Style {
    pub bold: bool,
    pub italic: bool,
    pub mono: bool,
    pub link: bool,
    pub underline: bool,
    pub strike: bool,
    pre: bool,
}

#[derive(Default)]
pub(super) struct Rendered {
    pub text: String,
    pub runs: Vec<(Range<usize>, Style)>,
    space: bool,
}

impl Rendered {
    fn newline(&mut self) {
        self.space = false;
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
    }

    fn append(&mut self, value: &str, style: Style) {
        let start = self.text.len();
        if style.pre {
            self.text.push_str(value);
        } else {
            // Inline tags alone do not insert a space, e.g. "<b>one</b>!".
            for ch in value.chars() {
                if matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0c') {
                    self.space = true;
                    continue;
                }
                if self.space && !self.text.is_empty() && !self.text.ends_with([' ', '\n']) {
                    self.text.push(' ');
                }
                self.space = false;
                self.text.push(ch);
            }
        }
        if start == self.text.len() || style == Style::default() {
            return;
        }
        if let Some((prev, previous_style)) = self.runs.last_mut()
            && *previous_style == style
            && prev.end == start
        {
            prev.end = self.text.len();
        } else {
            self.runs.push((start..self.text.len(), style));
        }
    }
}

fn block(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "dd"
            | "div"
            | "dl"
            | "dt"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "li"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "tr"
            | "ul"
    )
}

pub(super) fn render(body: &str) -> Rendered {
    let page = Html::parse_document(body);
    let mut out = Rendered::default();
    let mut style = Style::default();
    let mut parents = Vec::new();
    let mut lists: Vec<Option<i64>> = Vec::new();
    let mut hidden = None;
    // A single iterative walk avoids repeated ancestor scans on nested pages.
    for edge in page.root_element().traverse() {
        if let Some(id) = hidden {
            if matches!(edge, Edge::Close(node) if node.id() == id) {
                hidden = None;
            }
            continue;
        }
        match edge {
            Edge::Open(node) => {
                let el = match node.value() {
                    Node::Text(text) => {
                        out.append(text, style);
                        continue;
                    }
                    Node::Element(el) => el,
                    _ => continue,
                };
                let tag = el.name();
                if matches!(
                    tag,
                    "head"
                        | "script"
                        | "noscript"
                        | "style"
                        | "template"
                        | "iframe"
                        | "object"
                        | "svg"
                ) || el.attr("hidden").is_some()
                {
                    hidden = Some(node.id());
                    continue;
                }
                parents.push(style);
                if block(tag) {
                    out.newline();
                }
                match tag {
                    "br" => {
                        out.text.push('\n');
                        out.space = false;
                    }
                    "hr" => out.text.push_str("────────"),
                    "ol" => lists.push(Some(
                        el.attr("start").and_then(|s| s.parse().ok()).unwrap_or(1),
                    )),
                    "ul" => lists.push(None),
                    "li" => {
                        for _ in 1..lists.len().min(8) {
                            out.text.push_str("  ");
                        }
                        if let Some(Some(n)) = lists.last_mut() {
                            if let Some(value) = el.attr("value").and_then(|s| s.parse().ok()) {
                                *n = value;
                            }
                            out.text.push_str(&format!("{n}. "));
                            *n = n.saturating_add(1);
                        } else {
                            out.text.push_str("• ");
                        }
                    }
                    "th" | "td" => {
                        if !out.text.is_empty() && !out.text.ends_with('\n') {
                            out.text.push_str("  │  ");
                        }
                        style.bold |= tag == "th";
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "b" | "strong" | "dt" => {
                        style.bold = true
                    }
                    "i" | "em" | "address" | "blockquote" => style.italic = true,
                    "code" | "kbd" | "samp" | "pre" => {
                        style.mono = true;
                        style.pre |= tag == "pre";
                    }
                    "a" if el.attr("href").is_some() => style.link = true,
                    "u" | "ins" => style.underline = true,
                    "del" | "s" | "strike" => style.strike = true,
                    "img" => {
                        if let Some(alt) = el.attr("alt") {
                            out.append(alt, style);
                        }
                    }
                    _ => {}
                }
            }
            Edge::Close(node) => {
                let Node::Element(el) = node.value() else {
                    continue;
                };
                if block(el.name()) {
                    out.newline();
                }
                if matches!(el.name(), "ul" | "ol") {
                    lists.pop();
                }
                style = parents.pop().unwrap_or_default();
            }
        }
    }
    out.text.truncate(out.text.trim_end_matches('\n').len());
    out
}

pub(crate) fn render_html(body: &str) -> String {
    render(body).text
}
