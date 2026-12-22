use crate::{Entry, core::http_text::response_parts};
use std::collections::BTreeMap;
use url::Position;

#[derive(Clone, Copy)]
pub struct Options {
    pub match_method: bool,
    pub match_origin: bool,
    pub match_query: bool,
    pub compare_status: bool,
    pub compare_headers: bool,
    pub compare_body: bool,
    pub ignore_whitespace: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            match_method: true,
            match_origin: true,
            match_query: true,
            compare_status: true,
            compare_headers: false,
            compare_body: true,
            ignore_whitespace: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Added,
    Removed,
    Changed,
    Unchanged,
}

pub struct Row {
    /// Positions of the latest matching entries in each source. An absent side has no index.
    pub indices: [Option<usize>; 2],
    pub endpoint: String,
    pub state: State,
    pub before_status: Option<u16>,
    pub after_status: Option<u16>,
}

pub fn compare(before: &[Entry], after: &[Entry], options: Options) -> Vec<Row> {
    compare_scoped(before, after, options, [None, None])
}

pub fn compare_scoped(
    before: &[Entry],
    after: &[Entry],
    options: Options,
    scopes: [Option<&crate::core::scope::Scope>; 2],
) -> Vec<Row> {
    let mut endpoints = BTreeMap::<_, [Option<usize>; 2]>::new();
    for (side, entries) in [before, after].into_iter().enumerate() {
        for (i, e) in entries.iter().enumerate() {
            if e.request.is_empty()
                || e.tool.as_deref() == Some("link")
                || scopes[side].is_some_and(|scope| !scope.contains(&e.url))
            {
                continue;
            }
            let method = if options.match_method { &e.method } else { "" };
            let origin = if options.match_origin {
                e.origin()
            } else {
                String::new()
            };
            let target = if options.match_query {
                &e.url[Position::BeforePath..Position::AfterQuery]
            } else {
                e.url.path()
            };
            endpoints.entry((method, origin, target)).or_default()[side] = Some(i);
        }
    }
    let status = |e: &Entry| (e.status != 0).then_some(e.status);
    endpoints
        .into_iter()
        .map(|((method, origin, target), indices)| {
            let a = indices[0].map(|i| &before[i]);
            let b = indices[1].map(|i| &after[i]);
            let state = match (a, b) {
                (None, _) => State::Added,
                (_, None) => State::Removed,
                (Some(a), Some(b)) if same_response(a, b, options) => State::Unchanged,
                _ => State::Changed,
            };
            Row {
                indices,
                endpoint: if method.is_empty() {
                    format!("{origin}{target}")
                } else {
                    format!("{method} {origin}{target}")
                },
                state,
                before_status: a.and_then(status),
                after_status: b.and_then(status),
            }
        })
        .collect()
}

fn same_response(a: &Entry, b: &Entry, o: Options) -> bool {
    if a.status == 0 || b.status == 0 {
        return a.status == b.status;
    }
    if o.compare_status && a.status != b.status {
        return false;
    }
    let (lh, lb) = response_parts(&a.response);
    let (rh, rb) = response_parts(&b.response);
    let equal = |l: &str, r: &str| {
        if o.ignore_whitespace {
            l.split_whitespace().eq(r.split_whitespace())
        } else {
            l == r
        }
    };
    (!o.compare_headers || equal(lh, rh)) && (!o.compare_body || equal(lb, rb))
}
