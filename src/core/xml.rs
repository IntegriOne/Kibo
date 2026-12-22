use quick_xml::escape::escape;
use std::borrow::Cow;

pub(crate) fn valid(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

pub(crate) fn escaped_text(value: &str) -> Cow<'_, str> {
    if value.chars().all(valid) {
        escape(value)
    } else {
        escape(
            value
                .chars()
                .map(|c| if valid(c) { c } else { '\u{fffd}' })
                .collect::<String>(),
        )
    }
}
