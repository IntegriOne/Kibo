//! Local edit summary from script.RequestDiff. Values stay private.
use crate::core::http_message::HttpMessage;
use std::collections::HashMap;

#[derive(Default)]
struct Headers {
    names: Vec<(String, String)>,
    values: HashMap<String, Vec<String>>,
}
fn headers(message: &HttpMessage) -> Headers {
    let mut result = Headers::default();
    for line in message.header_lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let name = name.trim();
        let key = name.to_lowercase();
        if !result.values.contains_key(&key) {
            result.names.push((key.clone(), name.into()));
        }
        result
            .values
            .entry(key)
            .or_default()
            .push(value.trim().into());
    }
    result
}

pub fn summarise(before: &HttpMessage, after: &HttpMessage) -> Vec<String> {
    let mut changes = Vec::new();
    if before.raw() == after.raw() {
        return changes;
    }
    if before.start_line() != after.start_line() {
        changes.push("~ request line".into());
    }
    let old = headers(before);
    let new = headers(after);
    for (key, name) in &new.names {
        if !old.values.contains_key(key) {
            changes.push(format!("+ {name}"));
        }
    }
    for (key, name) in &new.names {
        if old.values.contains_key(key) && old.values.get(key) != new.values.get(key) {
            changes.push(format!("~ {name}"));
        }
    }
    for (key, name) in &old.names {
        if !new.values.contains_key(key) {
            changes.push(format!("- {name}"));
        }
    }
    if before.body() != after.body() {
        changes.push(format!(
            "body {} -> {} bytes",
            before.body().len(),
            after.body().len()
        ));
    }
    changes
}
