//! Tab-separated SQLi probe file parser (from `intruder.sqli.ProbeFile`).

use crate::intruder::sqli::{
    dbms::Dbms,
    error_signature::ErrorSignature,
    probe::{LEAST_LIKELY, MAX_DELAY_SECONDS, MOST_LIKELY, Probe, ProbeRole},
    technique::Technique,
};
use regex::RegexBuilder;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const PROBE_FIELDS: usize = 9;

/// Loads and validates a DBMS probe catalogue file from `path`, distinguishing missing files,
/// non-UTF-8/unsupported formats, empty catalogues, and corrupt entries.
pub fn load_file(path: &Path) -> Result<Dbms, String> {
    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("missing SQLi probe file: {}", path.display()));
        }
        Err(err) => {
            return Err(format!(
                "could not read SQLi probe file {}: {err}",
                path.display()
            ));
        }
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Err(format!(
            "unsupported binary or non-UTF-8 SQLi probe format: {}",
            path.display()
        ));
    };
    let id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("custom");
    parse(id, text)
}

/// Parses a tab-separated DBMS probe definition file (`title`, `error`, `probe` lines).
pub fn parse(id: &str, text: &str) -> Result<Dbms, String> {
    let mut title: Option<String> = None;
    let mut probes: Vec<Probe> = Vec::new();
    let mut signatures: Vec<ErrorSignature> = Vec::new();
    let mut payloads: HashSet<String> = HashSet::new();
    let mut pairs: HashMap<String, Vec<Probe>> = HashMap::new();
    let mut saw_entry = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        saw_entry = true;
        let fields: Vec<&str> = line.splitn(PROBE_FIELDS, '\t').collect();
        match fields[0] {
            "version" | "format" => {
                let value = fields.get(1).copied().unwrap_or("").trim();
                if !matches!(value, "1" | "sqli-v1") {
                    return Err(format!(
                        "{id} line {line_no}: unsupported probe catalogue version/format '{value}'"
                    ));
                }
            }
            "title" => {
                if fields.len() != 2 {
                    return Err(format!(
                        "{id} line {line_no}: a title line is: title, a tab, the title"
                    ));
                }
                title = Some(fields[1].to_string());
            }
            "error" => {
                if fields.len() != 3 {
                    return Err(format!(
                        "{id} line {line_no}: an error line is: error, a label, a regular expression"
                    ));
                }
                let pattern = RegexBuilder::new(fields[2])
                    .case_insensitive(true)
                    .build()
                    .map_err(|err| {
                        format!("{id} line {line_no}: the expression does not compile: {err}")
                    })?;
                signatures.push(ErrorSignature {
                    label: fields[1].to_string(),
                    pattern,
                });
            }
            "probe" => {
                if fields.len() != PROBE_FIELDS {
                    return Err(format!(
                        "{id} line {line_no}: a probe line has {PROBE_FIELDS} fields"
                    ));
                }
                let probe =
                    parse_probe(&fields).map_err(|err| format!("{id} line {line_no}: {err}"))?;
                if !payloads.insert(probe.text.clone()) {
                    return Err(format!(
                        "{id} line {line_no}: the payload is already in this file"
                    ));
                }
                if let Some(role) = probe.role {
                    let variants = pairs.entry(probe.pair.clone()).or_default();
                    if variants.iter().any(|v| v.role == Some(role)) {
                        return Err(format!(
                            "{id} line {line_no}: the pair has this variant already"
                        ));
                    }
                    if variants.iter().any(|v| v.priority != probe.priority) {
                        return Err(format!(
                            "{id} line {line_no}: both variants of a pair share a priority"
                        ));
                    }
                    variants.push(probe.clone());
                }
                probes.push(probe);
            }
            other => {
                return Err(format!("{id} line {line_no}: unknown line type '{other}'"));
            }
        }
    }

    if !saw_entry {
        return Err(format!("{id}: empty SQLi probe catalogue"));
    }
    let Some(title) = title else {
        return Err(format!("{id}: the file has no title line"));
    };
    for (pair_name, variants) in &pairs {
        if variants.len() != 2 {
            return Err(format!(
                "{id}: the pair '{pair_name}' needs a true and a false variant"
            ));
        }
    }

    Ok(Dbms {
        id: id.to_string(),
        title,
        probes,
        signatures,
    })
}

fn parse_probe(f: &[&str]) -> Result<Probe, String> {
    let technique = Technique::parse(f[1])?;
    let delay = if technique == Technique::Time {
        let d = f[5]
            .trim()
            .parse::<u32>()
            .map_err(|_| "a time probe needs a delay in seconds".to_string())?;
        if d < 1 || d > MAX_DELAY_SECONDS {
            return Err(format!(
                "the delay must be 1 to {MAX_DELAY_SECONDS} seconds"
            ));
        }
        d
    } else {
        if !f[5].is_empty() {
            return Err("only a time probe has a delay".to_string());
        }
        0
    };

    let priority = f[6]
        .trim()
        .parse::<u32>()
        .map_err(|_| "a probe needs a priority, 1 to 9".to_string())?;
    if priority < MOST_LIKELY || priority > LEAST_LIKELY {
        return Err(format!(
            "the priority must be {MOST_LIKELY} to {LEAST_LIKELY}"
        ));
    }

    let role = if technique == Technique::Boolean {
        if f[3].is_empty() {
            return Err("a boolean probe needs a pair name".to_string());
        }
        Some(ProbeRole::parse(f[4])?)
    } else {
        if !f[3].is_empty() || !f[4].is_empty() {
            return Err("only a boolean probe has a pair and a role".to_string());
        }
        None
    };

    if f[8].is_empty() {
        return Err("the payload is empty".to_string());
    }

    Ok(Probe {
        text: f[8].to_string(),
        technique,
        context: f[2].to_string(),
        pair: f[3].to_string(),
        role,
        delay_seconds: delay,
        priority,
        note: f[7].to_string(),
    })
}
