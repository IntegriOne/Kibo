//! Search only the selected sections of archived messages. Copy one chunk at
//! a time so concurrent windows do not each duplicate an entire workspace.
use super::{Options, Project};
use crate::message_view::sections;
use kibo::core::scope::Scope;
use regex::{Regex, RegexBuilder};

const CHUNK_BYTES: usize = 1024 * 1024;
const CHUNK_ROWS: usize = 512;

pub(super) struct Scan {
    pattern: Regex,
    options: Options,
    scope: Option<Scope>,
    generation: u64,
    pub(super) position: usize,
    end: usize,
}

pub(super) struct Job {
    pattern: Regex,
    options: Options,
    messages: Vec<(usize, [String; 2])>,
    batch: Batch,
}
#[derive(Debug, Clone)]
pub struct Batch {
    generation: u64,
    start: usize,
    end: usize,
    matches: Vec<usize>,
}

impl Scan {
    pub fn new(
        term: &str,
        options: Options,
        project: &Project,
        generation: u64,
    ) -> Result<Self, String> {
        let escaped;
        let expression = if options.regex {
            term
        } else {
            escaped = regex::escape(term);
            &escaped
        };
        let pattern = RegexBuilder::new(expression)
            .size_limit(1 << 20)
            .case_insensitive(!options.case_sensitive)
            .build()
            .map_err(|error| {
                let reason = error.to_string();
                let detail = reason
                    .lines()
                    .last()
                    .unwrap_or("Invalid expression")
                    .trim_start_matches("error: ");
                if options.regex {
                    format!("Invalid regex ({detail})")
                } else {
                    "Search text is too long.".into()
                }
            })?;
        Ok(Self {
            pattern,
            options,
            scope: options.in_scope.then(|| project.scope.clone()),
            generation,
            position: 0,
            end: project.entries.len(),
        })
    }

    pub fn job(&self, project: &Project) -> Option<Job> {
        let stop = self
            .end
            .min(self.position + CHUNK_ROWS)
            .min(project.entries.len());
        if self.position >= stop {
            return None;
        }
        let mut messages = Vec::new();
        let mut bytes = 0usize;
        let mut end = self.position;
        for index in self.position..stop {
            let e = &project.entries[index];
            if self
                .scope
                .as_ref()
                .is_some_and(|scope| !scope.contains(&e.url))
            {
                end = index + 1;
                continue;
            }
            let enabled = self.options.locations;
            let req = enabled[0] || enabled[2];
            let resp = enabled[1] || enabled[3];
            let size = usize::from(req) * e.request.len() + usize::from(resp) * e.response.len();
            // A single oversized message still gets searched in full.
            if !messages.is_empty() && bytes.saturating_add(size) > CHUNK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            end = index + 1;
            messages.push((
                index,
                [
                    if req {
                        e.request.clone()
                    } else {
                        String::new()
                    },
                    if resp {
                        e.response.clone()
                    } else {
                        String::new()
                    },
                ],
            ));
        }
        Some(Job {
            pattern: self.pattern.clone(),
            options: self.options,
            messages,
            batch: Batch {
                generation: self.generation,
                start: self.position,
                end,
                matches: Vec::new(),
            },
        })
    }

    pub fn accept(&mut self, batch: Batch, results: &mut Vec<usize>) -> bool {
        if self.generation != batch.generation || self.position != batch.start {
            return false;
        }
        self.position = batch.end;
        results.extend(batch.matches);
        true
    }
}

impl Job {
    pub fn run(mut self) -> Batch {
        let enabled = self.options.locations;
        for (index, messages) in self.messages {
            let found = messages.iter().enumerate().any(|(side, raw)| {
                if raw.is_empty() {
                    return false;
                }
                let (headers, body) = sections(raw);
                (enabled[side] && self.pattern.is_match(headers))
                    || (enabled[side + 2] && self.pattern.is_match(body))
            });
            if found != self.options.negative {
                self.batch.matches.push(index);
            }
        }
        self.batch
    }
}
