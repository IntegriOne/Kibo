//! Legacy results-table CSV import and export for local review.

pub mod abstract_generator;
pub mod attack_config_dialog;
pub mod attack_engine;
pub mod attack_file;
pub mod attack_filter;
pub mod attack_filter_dialog;
pub mod attack_type;
pub mod bit_flipper_generator;
pub mod brute_forcer_generator;
pub mod case_substitution_generator;
pub mod character_blocks_generator;
pub mod character_frobber_generator;
pub mod character_substitution_generator;
pub mod custom_iterator_generator;
pub mod dates_generator;
pub mod expression_list;
pub mod intruder_settings_panel;
pub mod intruder_tool;
pub mod list_choices;
pub mod null_payloads_generator;
pub mod numbers_generator;
pub mod options_panel;
pub mod payload_generator;
pub mod payload_processor;
pub mod payload_rules;
pub mod payload_set;
pub mod payloads_panel;
pub mod positions_panel;
pub mod response_grep;
pub mod results_window;
pub mod runtime_file_generator;
pub mod sandbox;
pub mod simple_list_generator;
pub mod sqli;
pub mod target_panel;

pub use attack_file::ColumnType;
pub use attack_type::AttackType;
pub use intruder_tool::AttackTab;

use crate::Result;
use indexmap::IndexMap;
use std::{
    fs::File,
    io::Read,
    path::Path,
    str::FromStr,
    sync::{LazyLock, Mutex},
};

const MAX_CACHED_INTRUDER_REGEX: usize = 1024;
type RegexCacheKey = (String, bool, bool);
static INTRUDER_REGEX_CACHE: LazyLock<Mutex<IndexMap<RegexCacheKey, Option<regex::Regex>>>> =
    LazyLock::new(|| Mutex::new(IndexMap::new()));

/// Compiles and caches an Intruder regex with no `size_limit` / `dfa_size_limit`
/// cap (for unrestricted fuzzing/grep expressions) while reusing compiled automata
/// across all payloads and responses.
pub(crate) fn cached_regex(
    pattern: &str,
    case_sensitive: bool,
    dot_matches_new_line: bool,
) -> Option<regex::Regex> {
    let key = (pattern.to_owned(), case_sensitive, dot_matches_new_line);
    if let Ok(guard) = INTRUDER_REGEX_CACHE.lock()
        && let Some(hit) = guard.get(&key)
    {
        return hit.clone();
    }
    let compiled = regex::RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .dot_matches_new_line(dot_matches_new_line)
        .build()
        .ok();
    if let Ok(mut guard) = INTRUDER_REGEX_CACHE.lock() {
        if guard.len() >= MAX_CACHED_INTRUDER_REGEX && !guard.contains_key(&key) {
            let _ = guard.shift_remove_index(0);
        }
        guard.insert(key, compiled.clone());
    }
    compiled
}

const LIMIT: usize = 8 * 1024 * 1024;
const HEADERS: &[&str] = &[
    "Request",
    "Payload",
    "Status code",
    "Time of day",
    "Response received",
    "Response completed",
    "Error",
    "Timeout",
    "Length",
    "Cookies",
    "Comment",
];

#[derive(Default)]
pub struct Results {
    pub rows: Vec<Row>,
}

#[derive(Debug)]
pub struct Row {
    pub number: u32,
    pub status: Option<u16>,
    pub first_byte_ms: Option<u64>,
    pub completed_ms: Option<u64>,
    pub error: bool,
    pub timed_out: bool,
    pub length: Option<u64>,
}

#[derive(Clone, Copy, Default)]
pub struct ResultFilter {
    pub status: Option<u16>,
    pub failed_only: bool,
}

/// Display fields kept only when opening the table for annotated review.
#[derive(Default)]
pub struct TableDetails {
    pub time_of_day: String,
    pub comment: String,
}

impl Results {
    fn read_csv(path: &Path) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        File::open(path)?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&Self::read_csv(path)?)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::read_rows(data, |_| {})
    }

    pub fn load_review(path: &Path) -> Result<(Self, Vec<TableDetails>)> {
        let mut details = Vec::new();
        let rows = Self::read_rows(&Self::read_csv(path)?, |record| {
            details.push(TableDetails {
                time_of_day: record[3].to_owned(),
                comment: record[10].to_owned(),
            });
        })?;
        Ok((rows, details))
    }

    fn read_rows(data: &[u8], mut inspect: impl FnMut(&csv::StringRecord)) -> Result<Self> {
        if data.len() > LIMIT {
            return Err("Results CSV exceeds 8 MiB".into());
        }
        let mut reader = csv::Reader::from_reader(data);
        let headers = reader.headers()?;
        if headers.len() > 256
            || !headers
                .iter()
                .take(HEADERS.len())
                .eq(HEADERS.iter().copied())
        {
            return Err("Expected a Kibo Intruder results-table CSV".into());
        }
        let mut rows = Vec::new();
        for (i, record) in reader.records().enumerate() {
            if i == 100_000 {
                return Err("Results CSV exceeds 100,000 rows".into());
            }
            let record = record?;
            inspect(&record);
            rows.push(Row {
                number: field(&record, i, 0)?
                    .ok_or_else(|| format!("Missing request number at row {}", i + 2))?,
                status: field(&record, i, 2)?,
                first_byte_ms: field(&record, i, 4)?,
                completed_ms: field(&record, i, 5)?,
                error: field(&record, i, 6)?.unwrap_or(false),
                timed_out: field(&record, i, 7)?.unwrap_or(false),
                length: field(&record, i, 8)?,
            });
        }
        Ok(Self { rows })
    }

    /// Save the whole model in its original order. Never copy payloads,
    /// cookies or custom columns into the exported table.
    pub fn export_review<'a>(
        &self,
        path: &Path,
        details: impl Fn(usize) -> (&'a str, &'a str),
    ) -> Result<()> {
        use crate::report::export::csv;
        use std::fmt::Write as _;
        if self.rows.len() > 100_000 {
            return Err("Results CSV exceeds 100,000 rows".into());
        }
        let mut out = HEADERS.join(",");
        out.push('\n');
        let number = |v: Option<u64>| v.map_or_else(String::new, |n| n.to_string());
        for (i, row) in self.rows.iter().enumerate() {
            let (time, comment) = details(i);
            writeln!(
                out,
                "{},,{},{},{},{},{},{},{},,{}",
                row.number,
                number(row.status.map(u64::from)),
                csv(time),
                number(row.first_byte_ms),
                number(row.completed_ms),
                row.error,
                row.timed_out,
                number(row.length),
                csv(comment)
            )?;
            if out.len() > LIMIT {
                return Err(
                    "Results CSV exceeds 8 MiB. Shorten the comments before exporting.".into(),
                );
            }
        }
        crate::core::write_local(path, true, |file| Ok(file.write_all(out.as_bytes())?))
    }

    pub fn matching(&self, filter: ResultFilter) -> impl Iterator<Item = &Row> {
        self.rows.iter().rev().filter(move |row| {
            (!filter.failed_only || row.error || row.timed_out)
                && filter
                    .status
                    .is_none_or(|status| row.status == Some(status))
        })
    }
}

fn field<T: FromStr>(record: &csv::StringRecord, i: usize, column: usize) -> Result<Option<T>> {
    let value = record.get(column).unwrap_or_default().trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse()
        .map(Some)
        .map_err(|_| format!("Invalid {} at row {}", HEADERS[column], i + 2).into())
}
