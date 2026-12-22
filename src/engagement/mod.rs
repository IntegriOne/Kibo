//! Read-only inspection of response text already stored in the project.

use crate::{Entry, core::http_text::response_parts};
use scraper::{ElementRef, Html};
use std::collections::HashSet;
use url::Url;

mod references;

const BODY_LIMIT: usize = 1024 * 1024;
const SCAN_LIMIT: usize = 8 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 256;
const RESULT_LIMIT: usize = 512;
const PREVIEW_LIMIT: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    HtmlComment,
    ScriptComment,
    ScriptReference,
    ScriptSource,
    PageReference,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::HtmlComment => "HTML comment",
            Self::ScriptComment => "Script comment",
            Self::ScriptReference => "Script reference",
            Self::ScriptSource => "Script source",
            Self::PageReference => "Page reference",
        }
    }

    pub fn is_comment(self) -> bool {
        matches!(self, Self::HtmlComment | Self::ScriptComment)
    }
}

pub struct Hit {
    pub entry: usize,
    pub kind: Kind,
    pub text: String,
    pub truncated: bool,
}

#[derive(Default)]
pub struct Inspection {
    pub hits: Vec<Hit>,
    pub inspected: usize,
    pub oversized: usize,
    pub limited: bool,
}

impl Inspection {
    fn push(&mut self, entry: usize, kind: Kind, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if self.hits.len() == RESULT_LIMIT {
            self.limited = true;
            return;
        }
        let end = text.floor_char_boundary(PREVIEW_LIMIT);
        self.hits.push(Hit {
            entry,
            kind,
            text: text[..end].into(),
            truncated: end != text.len(),
        });
    }
}

fn under(path: &str, scope: &str) -> bool {
    path == scope
        || path
            .strip_prefix(scope)
            .is_some_and(|left| scope.ends_with('/') || left.starts_with('/'))
}

pub fn inspect_scope(entries: &[Entry], selected: usize) -> Option<Inspection> {
    inspect(entries, selected, Search::Content)
}

pub fn find_references(entries: &[Entry], selected: usize) -> Option<Inspection> {
    inspect(entries, selected, Search::References)
}

#[derive(Clone, Copy, PartialEq)]
enum Search {
    Content,
    References,
}

fn inspect(entries: &[Entry], selected: usize, search: Search) -> Option<Inspection> {
    let target = &entries.get(selected)?.url;
    if !is_web_url(target) {
        return None;
    }
    let origin = target.origin();
    let mut report = Inspection::default();
    let mut seen = HashSet::new();
    let mut bytes = 0;
    for (i, entry) in entries.iter().enumerate().rev() {
        if entry.status == 0 || !is_web_url(&entry.url) {
            continue;
        }
        let same_origin = entry.url.origin() == origin;
        let qualifies = match search {
            Search::Content => same_origin && under(entry.url.path(), target.path()),
            Search::References => !same_origin || entry.url.path() != target.path(),
        };
        if !qualifies {
            continue;
        }
        let (headers, body) = response_parts(&entry.response);
        if body.is_empty()
            || !seen.insert((
                entry.method.as_str(),
                &entry.url[..url::Position::AfterQuery],
            ))
        {
            continue;
        }
        let mime = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, value)| {
                value
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let html = matches!(mime.as_str(), "text/html" | "application/xhtml+xml");
        let script = search == Search::Content
            && (mime.ends_with("/javascript")
                || mime.ends_with("/ecmascript")
                || mime == "application/x-javascript");
        if !html && !script {
            continue;
        }
        if body.len() > BODY_LIMIT {
            report.oversized += 1;
            continue;
        }
        if report.inspected == RESPONSE_LIMIT || bytes + body.len() > SCAN_LIMIT {
            report.limited = true;
            break;
        }
        bytes += body.len();
        report.inspected += 1;
        match search {
            Search::References => {
                references::inspect_links(body, &entry.url, target, i, &mut report)
            }
            Search::Content if script => {
                report.push(i, Kind::ScriptSource, body);
                script_comments(body, |text| report.push(i, Kind::ScriptComment, text));
            }
            Search::Content => inspect_html(body, i, &mut report),
        }
        if report.limited {
            break;
        }
    }
    Some(report)
}

fn is_web_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}

fn inspect_html(body: &str, i: usize, report: &mut Inspection) {
    let document = Html::parse_document(body);
    for node in document.tree.root().descendants() {
        if let Some(comment) = node.value().as_comment() {
            report.push(i, Kind::HtmlComment, &comment.comment);
        } else if let Some(script) =
            ElementRef::wrap(node).filter(|tag| tag.value().name() == "script")
        {
            if let Some(source) = script.attr("src") {
                report.push(i, Kind::ScriptReference, source);
            } else {
                let code = script.text().collect::<String>();
                report.push(i, Kind::ScriptSource, &code);
                script_comments(&code, |text| report.push(i, Kind::ScriptComment, text));
            }
        }
        if report.limited {
            break;
        }
    }
}

// Like the legacy finder, this is a comment heuristic, not a complete JS lexer.
fn script_comments(mut rest: &str, mut found: impl FnMut(&str)) {
    while let Some(start) = rest.find(['\'', '"', '`', '/']) {
        let quote = rest.as_bytes()[start];
        rest = &rest[start + 1..];
        if quote != b'/' {
            let mut escaped = false;
            let end = rest.bytes().enumerate().find_map(|(i, b)| {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == quote {
                    return Some(i + 1);
                } else if quote != b'`' && matches!(b, b'\r' | b'\n') {
                    return Some(i);
                }
                None
            });
            rest = &rest[end.unwrap_or(rest.len())..];
        } else if let Some(comment) = rest.strip_prefix('/') {
            let end = comment.find(['\r', '\n']).unwrap_or(comment.len());
            found(&comment[..end]);
            rest = &comment[end..];
        } else if let Some(comment) = rest.strip_prefix('*') {
            let Some(end) = comment.find("*/") else {
                found(comment);
                break;
            };
            found(&comment[..end]);
            rest = &comment[end + 2..];
        }
    }
}
