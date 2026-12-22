use crate::Result;
use similar::{Algorithm, ChangeTag, TextDiff, capture_diff_slices_deadline};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::time::{Duration, Instant};

#[derive(Default, PartialEq, Clone, Copy, Debug)]
pub enum Mode {
    #[default]
    Lines,
    Words,
    Bytes,
}

pub fn compare(a: &str, b: &str, mode: Mode) -> Result<String> {
    if a == b {
        return Ok(String::new());
    }
    if a.len() + b.len() > 256 * 1024 {
        return Err("Compare at most 256 KiB combined".into());
    }
    let mut result = String::new();
    let timeout = Duration::from_millis(350);
    if mode == Mode::Bytes {
        let (a, b) = (a.as_bytes(), b.as_bytes());
        for op in
            capture_diff_slices_deadline(Algorithm::Myers, a, b, Some(Instant::now() + timeout))
        {
            for (tag, bytes) in op.iter_slices(a, b) {
                if tag == ChangeTag::Equal {
                    continue;
                }
                let start = if tag == ChangeTag::Delete {
                    op.old_range().start
                } else {
                    op.new_range().start
                };
                for (i, chunk) in bytes.chunks(16).enumerate() {
                    write!(result, "{tag} {:08x} |", start + i * 16)?;
                    for byte in chunk {
                        write!(result, " {byte:02x}")?;
                    }
                    result.push('\n');
                }
            }
        }
    } else {
        let mut config = TextDiff::configure();
        config.timeout(timeout);
        let diff = if mode == Mode::Lines {
            config.diff_lines(a, b)
        } else {
            config.diff_words(a, b)
        };
        for change in diff
            .iter_all_changes()
            .filter(|c| c.tag() != ChangeTag::Equal)
        {
            let index = change.old_index().or(change.new_index()).unwrap_or(0) + 1;
            writeln!(
                result,
                "{index:>6}  {} {}",
                change.tag(),
                change.value().escape_debug()
            )?;
        }
    }
    Ok(result)
}

pub struct Stats {
    pub count: usize,
    pub unique: usize,
    pub shortest: usize,
    pub longest: usize,
    pub bits: Vec<f64>,
}

pub fn statistics(samples: &str) -> Result<Stats> {
    let lines: Vec<_> = samples.lines().filter(|s| !s.is_empty()).collect();
    let count = lines.len();
    if count == 0 {
        return Err("Paste one sample per line".into());
    }
    let shortest = lines.iter().map(|s| s.chars().count()).min().unwrap();
    let longest = lines.iter().map(|s| s.chars().count()).max().unwrap();
    if longest > 4096 || samples.len() > 4 * 1024 * 1024 {
        return Err("Use at most 4 MiB and 4096 characters per sample".into());
    }
    // Only positions present in every sample have the same denominator.
    let mut columns = vec![HashMap::new(); shortest];
    for line in &lines {
        for (col, c) in columns.iter_mut().zip(line.chars()) {
            *col.entry(c).or_insert(0usize) += 1;
        }
    }
    let bits = columns
        .iter()
        .map(|col| {
            col.values()
                .map(|&n| {
                    let p = n as f64 / count as f64;
                    -p * p.log2()
                })
                .sum()
        })
        .collect();
    Ok(Stats {
        count,
        unique: lines.into_iter().collect::<HashSet<_>>().len(),
        shortest,
        longest,
        bits,
    })
}
