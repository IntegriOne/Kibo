//! Mixed numeric and text ordering from ui.NumberSorter.
use serde_json::Value;
use std::{borrow::Cow, cmp::Ordering, collections::HashMap};

fn number(value: &Value) -> Option<f64> {
    if let Some(n) = value.as_f64() {
        return Some(n);
    }
    let text = value.as_str()?.trim();
    if text.len() > 18 {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let valid = match unsigned.split_once('.') {
        Some((whole, fraction)) => digits(whole) && digits(fraction),
        None => digits(unsigned),
    };
    if valid { text.parse().ok() } else { None }
}
fn blank(value: &Value) -> bool {
    value.is_null() || value.as_str().is_some_and(|s| s.trim().is_empty())
}
fn text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s),
        value => Cow::Owned(value.to_string()),
    }
}
pub fn natural_with(
    a: &Value,
    b: &Value,
    collate: impl FnOnce(&str, &str) -> Ordering,
) -> Ordering {
    match (blank(a), blank(b)) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => collate(&text(a), &text(b)),
    }
}
pub fn natural(a: &Value, b: &Value) -> Ordering {
    natural_with(a, b, str::cmp)
}
pub type Comparator = Box<dyn Fn(&Value, &Value) -> Ordering>;
#[derive(Default)]
pub struct NumberSorter {
    given: HashMap<usize, Comparator>,
}
impl NumberSorter {
    pub fn set_comparator(&mut self, column: usize, compare: Option<Comparator>) {
        match compare {
            Some(c) => {
                self.given.insert(column, c);
            }
            None => {
                self.given.remove(&column);
            }
        }
    }
    /// Leave declared dates and other typed columns with their model's comparator.
    pub fn compare(
        &self,
        column: usize,
        a: &Value,
        b: &Value,
        declared: Option<&Comparator>,
    ) -> Ordering {
        if let Some(compare) = self.given.get(&column).or(declared) {
            compare(a, b)
        } else {
            natural(a, b)
        }
    }
}
