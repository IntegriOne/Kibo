//! Resolves links in archived HTML without following them.

use super::{Inspection, Kind, is_web_url};
use scraper::{ElementRef, Html};
use std::collections::HashSet;
use url::Url;

pub(super) fn inspect_links(
    body: &str,
    source: &Url,
    target: &Url,
    index: usize,
    report: &mut Inspection,
) {
    let document = Html::parse_document(body);
    let elements = || {
        document
            .tree
            .root()
            .descendants()
            .filter_map(ElementRef::wrap)
    };
    // Resolve relative to the first base element with href, otherwise use the captured page URL.
    let base = elements().find_map(|node| {
        (node.value().name() == "base")
            .then(|| node.attr("href"))
            .flatten()
    });
    let base = base
        .and_then(|href| source.join(href).ok())
        .filter(is_web_url);
    let base = base.as_ref().unwrap_or(source);
    let target_origin = target.origin();
    let mut seen = HashSet::new();
    for element in elements() {
        let tag = element.value().name();
        for (attribute, value) in element.value().attrs() {
            if !url_attribute(tag, attribute) {
                continue;
            }
            let value = value.trim();
            if value.is_empty() || value.starts_with('#') {
                continue;
            }
            let Ok(url) = base.join(value) else {
                continue;
            };
            if !is_web_url(&url) || url.origin() != target_origin || url.path() != target.path() {
                continue;
            }
            if seen.insert((tag, attribute, value)) {
                report.push(
                    index,
                    Kind::PageReference,
                    &format!("<{tag}>  {attribute} = {value}"),
                );
                if report.limited {
                    return;
                }
            }
        }
    }
}

fn url_attribute(tag: &str, attribute: &str) -> bool {
    matches!(
        (tag, attribute),
        ("a" | "area" | "link", "href")
            | (
                "script"
                    | "img"
                    | "iframe"
                    | "frame"
                    | "embed"
                    | "audio"
                    | "video"
                    | "source"
                    | "track"
                    | "input",
                "src"
            )
            | ("form", "action")
            | ("button" | "input", "formaction")
            | ("video", "poster")
            | ("object", "data")
    )
}
