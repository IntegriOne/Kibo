//! Byte-preserving word and byte comparisons from comparer.Diff.
//! Blocks refer to offsets in the original inputs so switching between text and
//! hex never requires transcoding data or copying an entire response.

use std::{collections::HashMap, ops::Range};

const MAX_TOKENS: usize = 20_000;
const CELL_BUDGET: usize = 4_000_000;
pub const MAX_BOUNDED_DIFF_BYTES: usize = 4 * 1024 * 1024;

/// Bounded wrapper around [`compare`] refusing inputs larger than `max_bytes`
/// so huge binary responses never stall the UI worker thread.
pub fn compare_bounded(
    a: &[u8],
    b: &[u8],
    mode: Mode,
    max_bytes: usize,
) -> Result<Vec<Block>, String> {
    if a.len() > max_bytes || b.len() > max_bytes {
        return Err(format!(
            "COMPARER_LIMIT: input exceeds {max_bytes} byte diff limit"
        ));
    }
    Ok(compare(a, b, mode))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Words,
    Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Same,
    Deleted,
    Added,
    Modified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub kind: Kind,
    pub left: Range<usize>,
    pub right: Range<usize>,
}

pub fn differences(blocks: &[Block]) -> usize {
    blocks
        .iter()
        .filter(|block| block.kind != Kind::Same)
        .count()
}

// Character.isWhitespace restricted to ISO-8859-1. NBSP and NEL don't split a word.
fn whitespace(b: u8) -> bool {
    matches!(b, 9..=13 | 28..=32)
}

pub fn compare(a: &[u8], b: &[u8], mode: Mode) -> Vec<Block> {
    let tokens = |data: &[u8]| {
        if mode == Mode::Bytes {
            return data.len();
        }
        data.chunk_by(|x, y| whitespace(*x) == whitespace(*y))
            .take(MAX_TOKENS + 1)
            .count()
    };
    if tokens(a) <= MAX_TOKENS && tokens(b) <= MAX_TOKENS {
        let split = |x: &u8, y: &u8| mode == Mode::Words && whitespace(*x) == whitespace(*y);
        if let Some(blocks) = token_diff(a, b, a.chunk_by(split), b.chunk_by(split)) {
            return blocks;
        }
    }
    let lines_a = a.split_inclusive(|&b| b == b'\n');
    let lines_b = b.split_inclusive(|&b| b == b'\n');
    if lines_a.clone().nth(1).is_some() || lines_b.clone().nth(1).is_some() {
        if let Some(blocks) = token_diff(a, b, lines_a, lines_b) {
            return blocks;
        }
    }
    // A single long line can still have a small changed middle.
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut result = Vec::new();
    same(&mut result, 0, 0, head);
    change(&mut result, head..a.len() - tail, head..b.len() - tail);
    same(&mut result, a.len() - tail, b.len() - tail, tail);
    result
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    #[test]
    fn compare_bounded_rejects_oversized_inputs_and_allows_normal() {
        let small = compare_bounded(b"hello world", b"hello kibo", Mode::Words, 64)
            .expect("small diff must succeed");
        assert!(differences(&small) > 0);
        let huge = vec![b'x'; 128];
        let err = compare_bounded(&huge, b"y", Mode::Bytes, 64).expect_err("must reject oversized");
        assert!(err.starts_with("COMPARER_LIMIT"));
    }
}

fn same(out: &mut Vec<Block>, left: usize, right: usize, len: usize) {
    if len != 0 {
        out.push(Block {
            kind: Kind::Same,
            left: left..left + len,
            right: right..right + len,
        });
    }
}

fn change(out: &mut Vec<Block>, left: Range<usize>, right: Range<usize>) {
    let kind = match (left.is_empty(), right.is_empty()) {
        (true, true) => return,
        (true, false) => Kind::Added,
        (false, true) => Kind::Deleted,
        (false, false) => Kind::Modified,
    };
    out.push(Block { kind, left, right });
}

// Trim whole matching tokens before allocating the LCS table. This also lets
// large multi-line inputs with small edits take the precise path.
fn token_diff<'a>(
    a: &[u8],
    b: &[u8],
    mut x: impl DoubleEndedIterator<Item = &'a [u8]> + Clone,
    mut y: impl DoubleEndedIterator<Item = &'a [u8]> + Clone,
) -> Option<Vec<Block>> {
    let mut head = 0;
    while let (Some(l), Some(r)) = (x.clone().next(), y.clone().next()) {
        if l != r {
            break;
        }
        head += l.len();
        x.next();
        y.next();
    }
    let mut tail = 0;
    while let (Some(l), Some(r)) = (x.clone().next_back(), y.clone().next_back()) {
        if l != r {
            break;
        }
        tail += l.len();
        x.next_back();
        y.next_back();
    }
    let n = x.clone().count();
    let m = y.clone().count();
    if n.checked_mul(m)? > CELL_BUDGET {
        return None;
    }
    let mut out = Vec::new();
    same(&mut out, 0, 0, head);
    let ends = (a.len() - tail, b.len() - tail);
    if n != 0 && m != 0 {
        let mut ids = HashMap::new();
        let mut intern = |token: &'a [u8]| {
            let next = ids.len();
            let id = *ids.entry(token).or_insert(next);
            (id, token.len())
        };
        let left: Vec<_> = x.map(&mut intern).collect();
        let right: Vec<_> = y.map(intern).collect();
        let mut cursor = (head, head);
        for (l, r, len) in matches(&left, &right, ends).into_iter().rev() {
            change(&mut out, cursor.0..l, cursor.1..r);
            if let Some(last) = out.last_mut().filter(|block| block.kind == Kind::Same) {
                last.left.end += len;
                last.right.end += len;
            } else {
                same(&mut out, l, r, len);
            }
            cursor = (l + len, r + len);
        }
        change(&mut out, cursor.0..ends.0, cursor.1..ends.1);
    } else {
        change(&mut out, head..ends.0, head..ends.1);
    }
    same(&mut out, ends.0, ends.1, tail);
    Some(out)
}

/// Return matching spans in reverse order. Prefer deletions on ties.
fn matches(
    a: &[(usize, usize)],
    b: &[(usize, usize)],
    (mut left, mut right): (usize, usize),
) -> Vec<(usize, usize, usize)> {
    #[derive(Clone, Copy)]
    enum Step {
        Both,
        Up,
        Left,
    }
    let mut steps = Vec::with_capacity(a.len() * b.len());
    let mut scores = vec![0usize; b.len() + 1];
    for &(id, _) in a {
        let mut diagonal = 0;
        for (j, &(other, _)) in b.iter().enumerate() {
            let up = scores[j + 1];
            if id == other {
                scores[j + 1] = diagonal + 1;
                steps.push(Step::Both);
            } else if up >= scores[j] {
                steps.push(Step::Up);
            } else {
                scores[j + 1] = scores[j];
                steps.push(Step::Left);
            }
            diagonal = up;
        }
    }
    let (mut i, mut j) = (a.len(), b.len());
    let mut spans = Vec::new();
    while i > 0 && j > 0 {
        let step = steps[(i - 1) * b.len() + j - 1];
        if !matches!(step, Step::Left) {
            i -= 1;
            left -= a[i].1;
        }
        if !matches!(step, Step::Up) {
            j -= 1;
            right -= b[j].1;
        }
        if matches!(step, Step::Both) {
            spans.push((left, right, a[i].1));
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_handles_single_line_edits_and_large_identical_prefix_suffix() {
        let left = b"alpha beta gamma delta";
        let right = b"alpha BETA gamma delta";
        let blocks = compare(left, right, Mode::Words);
        assert_eq!(differences(&blocks), 1);
        assert!(blocks.iter().any(|b| b.kind == Kind::Modified));

        let big_a = format!("{}MIDDLE_A{}", "x".repeat(30_000), "y".repeat(30_000));
        let big_b = format!("{}MIDDLE_B{}", "x".repeat(30_000), "y".repeat(30_000));
        let single_line = compare(big_a.as_bytes(), big_b.as_bytes(), Mode::Bytes);
        assert_eq!(differences(&single_line), 1);
    }
}
