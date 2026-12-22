//! Editing commands from ui.EditorKeys. Carets count Unicode characters.
use std::{collections::VecDeque, ops::Range};

const LIMIT: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Undo,
    Redo,
    DeleteLine,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Document {
    pub text: String,
    pub caret: usize,
}

fn byte_at(text: &str, caret: usize) -> usize {
    text.char_indices()
        .nth(caret)
        .map_or(text.len(), |(i, _)| i)
}

// Logical rows exclude the terminator. Keep a final empty row when the text
// ends in a line break, just as the editor does. The second offset is the
// start of the following row, so neither half of a paired break is editable.
fn rows(text: &str) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
    let mut start = Some(0);
    std::iter::from_fn(move || {
        let at = start.take()?;
        let Some(len) = text[at..].find(['\r', '\n']) else {
            return Some((at..text.len(), text.len()));
        };
        let end = at + len;
        let tail = &text[end..];
        let next = end
            + if tail.starts_with("\r\n") || tail.starts_with("\n\r") {
                2
            } else {
                1
            };
        start = Some(next);
        Some((at..end, next))
    })
}

/// Map a logical line and a UTF-8 byte column to the history's character index.
pub fn caret_at(text: &str, line: usize, column: usize) -> usize {
    let Some((row, _)) = rows(text).nth(line) else {
        return text.chars().count();
    };
    let at = text.floor_char_boundary(row.start + column.min(row.len()));
    text[..at].chars().count()
}

/// Enter follows the current row, or the preceding row at end of file.
pub fn line_ending_at(text: &str, line: usize) -> &str {
    rows(text)
        .take(line.saturating_add(1))
        .filter_map(|(row, next)| (row.end < next).then(|| &text[row.end..next]))
        .last()
        .unwrap_or("\n")
}

fn row_at(text: &str, at: usize) -> (usize, Range<usize>, usize) {
    let (line, (row, next)) = rows(text)
        .enumerate()
        .find(|(_, (row, next))| at < *next || row.end == text.len())
        .expect("rows always includes the final line");
    (line, row, next)
}

/// Restore a history position without placing the cursor inside a line ending.
pub fn line_column(text: &str, caret: usize) -> (usize, usize) {
    let at = byte_at(text, caret);
    let (line, row, _) = row_at(text, at);
    (line, (at - row.start).min(row.len()))
}

pub fn delete_line(text: &str, caret: usize) -> Document {
    let pos = byte_at(text, caret);
    let (_, row, cut) = row_at(text, pos);
    let start = row.start;
    let column = text[start..pos.min(row.end)].chars().count();
    let next = text[cut..]
        .split(['\r', '\n'])
        .next()
        .unwrap_or_default()
        .chars()
        .count();
    let mut out = String::with_capacity(text.len() - (cut - start));
    out.push_str(&text[..start]);
    out.push_str(&text[cut..]);
    Document {
        text: out,
        caret: text[..start].chars().count() + column.min(next),
    }
}

/// A single changed span (with byte offsets at UTF-8 boundaries), even for a batch edit.
#[derive(Debug)]
struct Edit {
    at: usize,
    removed: String,
    inserted: String,
    before: usize,
    after: usize,
}
impl Edit {
    fn unchanged_edges(old: &str, new: &str) -> (usize, usize) {
        let at = old
            .chars()
            .zip(new.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>();
        let (old_tail, new_tail) = (&old[at..], &new[at..]);
        let suffix = old_tail
            .chars()
            .rev()
            .zip(new_tail.chars().rev())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>();
        (at, suffix)
    }
    fn between(old: &str, before: usize, new: &str, after: usize) -> Option<Self> {
        if old == new {
            return None;
        }
        let (at, suffix) = Self::unchanged_edges(old, new);
        Some(Self {
            at,
            removed: old[at..old.len() - suffix].into(),
            inserted: new[at..new.len() - suffix].into(),
            before,
            after,
        })
    }
    fn apply(&self, doc: &mut Document, undo: bool) -> bool {
        let (from, to, pos) = if undo {
            (&self.inserted, &self.removed, self.before)
        } else {
            (&self.removed, &self.inserted, self.after)
        };
        let end = self.at + from.len();
        if doc.text.get(self.at..end) != Some(from.as_str()) {
            return false;
        }
        doc.text.replace_range(self.at..end, to);
        doc.caret = pos.min(doc.text.chars().count());
        true
    }
}

/// Keep a caret in unchanged text anchored to that text after a field edit.
/// Positions are character counts, while the shared prefix and suffix use bytes.
pub fn caret_after_change(old: &str, before: usize, new: &str) -> usize {
    let (start, suffix) = Edit::unchanged_edges(old, new);
    let pos = byte_at(old, before);
    if pos <= start {
        return before;
    }
    let trailing = (old.len() - pos).min(suffix);
    new[..new.len() - trailing].chars().count()
}

#[derive(Default)]
pub struct EditorKeys {
    undo: VecDeque<Edit>,
    redo: Vec<Edit>,
}
impl EditorKeys {
    pub fn forget_history(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
    pub fn record(&mut self, old: &Document, new: &Document) {
        self.record_change(&old.text, old.caret, &new.text, new.caret);
    }
    pub fn record_change(&mut self, old: &str, before: usize, new: &str, after: usize) {
        if let Some(edit) = Edit::between(old, before, new, after) {
            self.redo.clear();
            if self.undo.len() == LIMIT {
                self.undo.pop_front();
            }
            self.undo.push_back(edit);
        }
    }
    pub fn as_one_edit(&mut self, doc: &mut Document, change: impl FnOnce(&mut Document)) {
        let old = doc.clone();
        change(doc);
        doc.caret = doc.caret.min(doc.text.chars().count());
        self.record(&old, doc);
    }
    pub fn undo(&mut self, doc: &mut Document) -> bool {
        let Some(edit) = self.undo.pop_back() else {
            return false;
        };
        if !edit.apply(doc, true) {
            self.forget_history();
            return false;
        }
        self.redo.push(edit);
        true
    }
    pub fn redo(&mut self, doc: &mut Document) -> bool {
        let Some(edit) = self.redo.pop() else {
            return false;
        };
        if !edit.apply(doc, false) {
            self.forget_history();
            return false;
        }
        self.undo.push_back(edit);
        true
    }
    pub fn apply(&mut self, command: Command, doc: &mut Document) -> bool {
        match command {
            Command::Undo => self.undo(doc),
            Command::Redo => self.redo(doc),
            Command::DeleteLine => {
                let next = delete_line(&doc.text, doc.caret);
                if next.text == doc.text {
                    return false;
                }
                self.record(doc, &next);
                *doc = next;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_line_and_compound_undo_match_editor_keys_test() {
        let mid = delete_line("one\ntwo\nthree", 5);
        assert_eq!(mid.text, "one\nthree");
        assert_eq!(mid.caret, 5);

        assert_eq!(delete_line("a\nb\nc", 0).text, "b\nc");
        assert_eq!(delete_line("a\nb\nc", 4).text, "a\nb\n");

        let clamp = delete_line("longline\nhi\nx", 6);
        assert_eq!(clamp.text, "hi\nx");
        assert_eq!(clamp.caret, 2);

        assert_eq!(delete_line("only", 2).text, "");
        assert_eq!(delete_line("", 0).text, "");

        let mut keys = EditorKeys::default();
        let mut doc = Document {
            text: "x=a%20b".into(),
            caret: 7,
        };
        keys.as_one_edit(&mut doc, |d| {
            d.text = "x=a b".into();
            d.caret = 5;
        });
        assert!(keys.undo(&mut doc));
        assert_eq!(doc.text, "x=a%20b");
        assert_eq!(doc.caret, 7);
        assert!(keys.redo(&mut doc));
        assert_eq!(doc.text, "x=a b");
        assert_eq!(doc.caret, 5);
    }
}
