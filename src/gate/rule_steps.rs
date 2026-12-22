//! Compact storage for archived progress lines from gate.RuleSteps.
//! The names and addresses use separate, monotonically assigned indices.
use std::{
    collections::HashMap,
    fmt::Write,
    sync::{Arc, RwLock, RwLockReadGuard},
};

const ADDRESS_BITS: u32 = 22;
const RULES: usize = 1 << (u32::BITS - ADDRESS_BITS);
const ADDRESSES: usize = 1 << ADDRESS_BITS;
pub const MOST: usize = 8_000_000;

pub fn address(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or_default()
}

pub fn parse(line: &str) -> Option<(&str, &str)> {
    let at = [line.find(": http://"), line.find(": https://")]
        .into_iter()
        .flatten()
        .min()?;
    (at > 0).then(|| (&line[..at], address(&line[at + 2..])))
}

#[derive(Default)]
struct Dictionary {
    values: Vec<Arc<str>>,
    positions: HashMap<Arc<str>, u32>,
}

impl Dictionary {
    fn insert(&mut self, text: &str) -> u32 {
        let index = self.values.len() as u32;
        let text = Arc::<str>::from(text);
        self.positions.insert(Arc::clone(&text), index);
        self.values.push(text);
        index
    }

    fn lines(&self, from: i32) -> String {
        let mut result = String::new();
        for value in self.values.iter().skip(from.max(0) as usize) {
            if !result.is_empty() {
                result.push('\n');
            }
            result.extend(
                value
                    .chars()
                    .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c }),
            );
        }
        result
    }
}

#[derive(Default)]
struct Record {
    names: Dictionary,
    addresses: Dictionary,
    steps: Vec<u32>,
    full: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Batch {
    pub steps: String,
    pub names: String,
    pub addresses: String,
    pub next: usize,
    pub more: bool,
    pub full: bool,
}

#[derive(Default)]
pub struct RuleSteps {
    record: RwLock<Record>,
}

impl RuleSteps {
    fn read(&self) -> RwLockReadGuard<'_, Record> {
        self.record.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn count(&self) -> usize {
        self.read().steps.len()
    }
    pub fn full(&self) -> bool {
        self.read().full
    }

    pub fn started(&self, name: &str, address: &str) {
        let mut record = self.record.write().unwrap_or_else(|e| e.into_inner());
        if record.full {
            return;
        }
        let rule = record.names.positions.get(name).copied();
        let location = record.addresses.positions.get(address).copied();
        // Check both limits before inserting into either dictionary. Existing
        // values remain usable when a dictionary has exactly reached capacity.
        if record.steps.len() >= MOST
            || (rule.is_none() && record.names.values.len() >= RULES)
            || (location.is_none() && record.addresses.values.len() >= ADDRESSES)
        {
            record.full = true;
            return;
        }
        let rule = rule.unwrap_or_else(|| record.names.insert(name));
        let location = location.unwrap_or_else(|| record.addresses.insert(address));
        record.steps.push((rule << ADDRESS_BITS) | location);
    }

    pub fn after(&self, after: i32, names_from: i32, addresses_from: i32, most: i32) -> Batch {
        let record = self.read();
        let len = record.steps.len();
        let from = (after.max(0) as usize).min(len);
        let next = from.saturating_add(most.max(1) as usize).min(len);
        let mut steps = String::new();
        let mut previous = None;
        for &step in &record.steps[from..next] {
            let rule = step >> ADDRESS_BITS;
            let address = step & (ADDRESSES as u32 - 1);
            if previous == Some(rule) {
                steps.push(',');
            } else {
                if previous.is_some() {
                    steps.push(';');
                }
                write!(&mut steps, "{rule}:").expect("writing to a string");
                previous = Some(rule);
            }
            write!(&mut steps, "{address}").expect("writing to a string");
        }
        Batch {
            steps,
            names: record.names.lines(names_from),
            addresses: record.addresses.lines(addresses_from),
            next,
            more: next < len,
            full: record.full,
        }
    }
}
