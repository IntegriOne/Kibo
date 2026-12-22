//! Decode a single layer in the editable Repeater selection.
use super::{App, Popup, Tab, text_editor};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use kibo::{core::bytes, decoder::transforms::Transforms};

use kibo::core::message_inspector::url_text;

fn decode(input: &str) -> Option<(&'static str, String)> {
    let transforms = Transforms::default();
    let raw = input.as_bytes();
    let (format, text) = if input.contains('%')
        && let Some(decoded) = url_text(input)
    {
        ("URL", decoded)
    } else if input.contains('&') && input.contains(';') {
        (
            "HTML",
            html_escape::decode_html_entities(input).into_owned(),
        )
    } else if input.contains("\\u")
        && let Ok(bytes) = transforms.decode("unicode escape", raw)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded != input
    {
        ("Unicode escape", decoded)
    } else if input.contains("\\x")
        && let Ok(bytes) = transforms.decode("hex escape", raw)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded != input
    {
        ("Hex escape", decoded)
    } else if input.split('.').count() == 3
        && let Ok(bytes) = transforms.decode("jwt", raw)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded.contains("=== HEADER ===")
    {
        ("JWT", decoded)
    } else if input.as_bytes().windows(3).any(|w| {
        w[0] == b'='
            && w[1].is_ascii_hexdigit()
            && w[2].is_ascii_hexdigit()
            && !w[1].is_ascii_lowercase()
            && !w[2].is_ascii_lowercase()
    }) && let Ok(bytes) = transforms.decode("quoted-printable", raw)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded != input
    {
        ("Quoted-Printable", decoded)
    } else {
        // Prefer fixed-width byte groups to Base64 when both alphabets match.
        let grouped = |width, max| {
            input
                .split_ascii_whitespace()
                .all(|s| s.len() == width && s.bytes().all(|b| (b'0'..=max).contains(&b)))
        };
        let spaced = input.contains([' ', '\t', '\n', '\r']);
        let hex = input.split_ascii_whitespace().all(|s| {
            (if spaced {
                s.len() == 2
            } else {
                s.len() >= 2 && s.len().is_multiple_of(2)
            }) && s.bytes().all(|b| b.is_ascii_hexdigit())
        });
        let base32 = {
            let trimmed = input.trim();
            !trimmed.is_empty()
                && trimmed.len() >= 8
                && trimmed.len().is_multiple_of(8)
                && trimmed.bytes().rev().take_while(|&b| b == b'=').count() >= 3
                && trimmed
                    .bytes()
                    .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='))
        };
        let (name, bytes) = if grouped(8, b'1') {
            ("Binary", transforms.decode("binary", raw).ok()?)
        } else if spaced && grouped(3, b'7') {
            ("Octal", transforms.decode("octal", raw).ok()?)
        } else if hex {
            ("Hex", transforms.decode("hex", raw).ok()?)
        } else if base32 {
            ("Base32", transforms.decode("base32", raw).ok()?)
        } else {
            let compact = input.split_ascii_whitespace().collect::<String>();
            let url = compact.contains(['-', '_']);
            let codec = match (url, compact.ends_with('=')) {
                (true, true) => URL_SAFE,
                (true, false) => URL_SAFE_NO_PAD,
                (false, true) => STANDARD,
                (false, false) => STANDARD_NO_PAD,
            };
            (
                if url { "Base64 URL" } else { "Base64" },
                codec.decode(compact).ok()?,
            )
        };
        // Explicit padding can also identify a Latin-1 value from the legacy editor.
        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) if input.ends_with('=') => bytes::latin1(e.as_bytes()),
            Err(_) => return None,
        };
        (name, text)
    };
    let printable = text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'));
    (printable && !text.is_empty() && text != input).then_some((format, text))
}

impl App {
    pub(crate) fn selected_saved_text(&self, response: bool) -> Option<&str> {
        if self.tab != Tab::Repeater || self.draft_hidden() || !(response || self.drafts.original) {
            return None;
        }
        let raw = if response && let Some((_, live)) = self.active_live_response() {
            live
        } else {
            let entry = self.project.entries.get(self.draft_source()?)?;
            if response {
                &entry.response
            } else {
                &entry.request
            }
        };
        self.panes[usize::from(response)].explicit_selection(raw)
    }

    pub(super) fn preview_decoded_selection(&mut self, response: bool) {
        let selected = if self.popup == Some(Popup::Decoded) {
            self.drafts.decoded.as_str()
        } else {
            let Some(text) = self.selected_saved_text(response) else {
                return;
            };
            text
        };
        if let Some((format, text)) = decode(selected) {
            self.drafts.decoded = text;
            self.status = format!("Decoded {format} selection");
            self.popup = Some(Popup::Decoded);
        } else {
            self.status = "No text encoding recognized. Selection unchanged.".into();
        }
    }

    pub(super) fn decode_draft_selection(&mut self, delete_if_empty: bool) {
        if self.tab != Tab::Repeater
            || self.drafts.original
            || self.draft_hidden()
            || !matches!(
                self.popup,
                None | Some(Popup::Editor(crate::edit_menu::Menu::Draft))
            )
        {
            return;
        }
        self.popup = None;
        let editor = &self.editors[0];
        let Some(selected) = crate::edit_menu::editor_selection(editor) else {
            if delete_if_empty {
                self.delete_draft_line();
            }
            return;
        };
        let Some((format, result)) = decode(&selected) else {
            self.status = "No text encoding recognized. Selection unchanged.".into();
            return;
        };
        self.replace_draft_selection(result);
        self.status = format!("Decoded {format} selection");
    }

    pub(crate) fn replace_draft_selection(&mut self, result: String) {
        let cursor = self.editors[0].cursor();
        let Some(anchor) = cursor.selection else {
            return;
        };
        let start = if (anchor.line, anchor.column) < (cursor.position.line, cursor.position.column)
        {
            anchor
        } else {
            cursor.position
        };
        let edit = if result.is_empty() {
            text_editor::Edit::Delete
        } else {
            text_editor::Edit::Paste(result.into())
        };
        self.edit_draft(text_editor::Action::Edit(edit));
        // Keep the result selected so another press can decode the next layer.
        let end = self.editors[0].cursor().position;
        self.editors[0].move_to(text_editor::Cursor {
            position: end,
            selection: (end != start).then_some(start),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_encodings_without_turning_plain_words_or_binary_into_garbage() {
        for (input, expected) in [
            ("hello%20world", "hello world"),
            ("caf%C3%A9", "café"),
            ("caf%e9", "café"),
            ("%u6771%u4eac", "東京"),
            ("caf%C3%A9+%u6771%U4eac%20%uD83D%uDE00", "café 東京 😀"),
            ("%u002541%2520", "%41%20"),
            ("100% &amp; more", "100% & more"),
            ("A &amp; B &#x1F600;", "A & B 😀"),
            ("SGVsbG8=", "Hello"),
            ("SGVsbG8", "Hello"),
            ("8J-YgA", "😀"),
            ("TWFu", "Man"),
            ("4869", "Hi"),
            ("48 69", "Hi"),
            ("01001000 01101001", "Hi"),
            ("110 151", "Hi"),
            (r"\u0048\u0069", "Hi"),
            (r"\x48\x69", "Hi"),
            ("MZXW6===", "foo"),
            ("hello=20world", "hello world"),
        ] {
            assert_eq!(decode(input).unwrap().1, expected, "{input}");
        }
        let jwt = decode("eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWxpY2UifQ.").expect("jwt decode");
        assert_eq!(jwt.0, "JWT");
        assert!(jwt.1.contains("alice"));
        for input in [
            "",
            "hello",
            "test",
            "bad%2",
            "%uD83D",
            "%u123",
            "%uXYZ0",
            "%00",
            "AQID",
            "plain text!",
            "&unknown;",
        ] {
            assert_eq!(decode(input), None, "{input}");
        }
    }

    #[test]
    fn reverse_selection_preserves_both_neighbors_and_selects_multiline_output() {
        let mut app = App::default();
        app.create_draft("π=A%0AB&z=2".into(), None);
        app.editors[0].move_to(text_editor::Cursor {
            position: text_editor::Position { line: 0, column: 3 },
            selection: Some(text_editor::Position { line: 0, column: 8 }),
        });
        app.decode_draft_selection(false);
        assert_eq!(app.project.drafts[0], "π=A\nB&z=2");
        assert_eq!(app.editors[0].selection().as_deref(), Some("A\nB"));
    }
}
