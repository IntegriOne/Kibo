//! Saved session check and out-of-scope views from ApplicationLoginPanel.
use crate::core::log_entry::LogEntry;
use crate::engine::scan_auth::{Candidate, Check};
use std::collections::{BTreeSet, HashSet};

pub fn tab_title(title: &str, count: usize) -> String {
    if count == 0 {
        title.into()
    } else {
        format!("{title} ({count})")
    }
}
pub fn typed_addresses(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    text.split([
        '\r', '\n', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}',
    ])
    .map(str::trim)
    .filter(|s| !s.is_empty() && seen.insert((*s).to_owned()))
    .map(str::to_owned)
    .collect()
}
pub fn matching<'a>(pages: &'a [String], typed: &str) -> Vec<&'a str> {
    let query = typed.to_lowercase();
    let words: Vec<_> = query.split_whitespace().collect();
    pages
        .iter()
        .filter(|page| {
            let lower = page.to_lowercase();
            words.iter().all(|word| lower.contains(*word))
        })
        .map(String::as_str)
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Exclusions,
    Checks,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedCheck {
    pub check: Check,
    /// Display labels supplied by the archive, never session header values.
    pub monitors: Vec<String>,
    pub verified: bool,
    pub sample_index: Option<usize>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    ChooseSavedCheck,
}

#[derive(Clone)]
pub struct ApplicationLoginPanel {
    pub skip_logout: bool,
    pub skip_loops: bool,
    avoid: Vec<String>,
    checks: Vec<SavedCheck>,
    section: Section,
    selected_check: Option<usize>,
    notice: Option<String>,
}
impl Default for ApplicationLoginPanel {
    fn default() -> Self {
        Self {
            skip_logout: true,
            skip_loops: true,
            avoid: Vec::new(),
            checks: Vec::new(),
            section: Section::Exclusions,
            selected_check: None,
            notice: None,
        }
    }
}
impl ApplicationLoginPanel {
    pub fn exclusions(&self) -> &[String] {
        &self.avoid
    }
    pub fn checks(&self) -> &[SavedCheck] {
        &self.checks
    }
    pub fn has_open_dialog(&self) -> bool {
        false
    }
    pub fn add_exclusions(&mut self, values: impl IntoIterator<Item = String>) {
        let mut known: HashSet<String> = self.avoid.iter().map(|v| v.trim().to_owned()).collect();
        for value in values {
            let trimmed = value.trim();
            if !trimmed.is_empty() && known.insert(trimmed.to_owned()) {
                self.avoid.push(trimmed.to_owned());
            }
        }
    }
    /// Validate against the selected archive again before adding the row.
    /// An earlier dialog result can be stale after a project change.
    pub fn add_check(&mut self, check: Check, monitors: Vec<String>, sample: &Candidate) -> bool {
        self.insert_check(check, monitors, sample, None)
    }
    /// Associate the chosen sample index from SessionCheckDialog when duplicate request labels exist.
    pub fn add_check_for_sample(
        &mut self,
        check: Check,
        monitors: Vec<String>,
        examples: &[Candidate],
        sample_index: usize,
    ) -> bool {
        let Some(sample) = examples.get(sample_index) else {
            self.notice = Some("The chosen sample is no longer available.".into());
            return false;
        };
        self.insert_check(check, monitors, sample, Some(sample_index))
    }
    fn insert_check(
        &mut self,
        check: Check,
        monitors: Vec<String>,
        sample: &Candidate,
        sample_index: Option<usize>,
    ) -> bool {
        if sample.service != check.service
            || sample.method != check.method
            || sample.target != check.target
        {
            self.notice =
                Some("The selected request changed. Review the saved samples again.".into());
            return false;
        }
        let check = match sample.review(&check.text) {
            Ok(verified) => verified,
            Err(proof) => {
                self.notice = Some(proof.measured);
                return false;
            }
        };
        self.selected_check = Some(self.checks.len());
        self.checks.push(SavedCheck {
            check,
            monitors,
            verified: true,
            sample_index,
        });
        self.section = Section::Checks;
        self.notice = None;
        true
    }
    /// Use cached request paths to avoid loading archived message bodies.
    pub fn available_pages(&self, entries: &[LogEntry], sites: &[String]) -> Vec<String> {
        let sites: HashSet<&str> = sites.iter().map(String::as_str).collect();
        let excluded: HashSet<&str> = self.avoid.iter().map(|s| s.trim()).collect();
        let mut pages = BTreeSet::new();
        for entry in entries.iter().rev().take(20_000) {
            let mut site = entry.meta.service.url();
            if !sites.contains(site.as_str()) {
                continue;
            }
            let path = &entry.request_info().path;
            if path.is_empty() || path == "/" {
                continue;
            }
            site.push_str(path);
            if !excluded.contains(site.as_str()) {
                pages.insert(site);
            }
        }
        pages.into_iter().collect()
    }
    pub fn verify_saved(&mut self, examples: &[Candidate]) {
        let mut passed = 0;
        for row in &mut self.checks {
            let check = &mut row.check;
            let exact = row.sample_index.and_then(|idx| {
                examples.get(idx).filter(|candidate| {
                    candidate.service == check.service
                        && candidate.method == check.method
                        && candidate.target == check.target
                })
            });
            row.verified = false;
            if let Some(candidate) = exact {
                let proof = candidate.prove(&check.text);
                row.verified = proof.usable;
                if row.verified {
                    passed += 1;
                }
                check.measured = proof.measured;
                continue;
            }
            let mut matches = examples.iter().enumerate().filter(|(_, candidate)| {
                candidate.service == check.service
                    && candidate.method == check.method
                    && candidate.target == check.target
            });
            let first = matches.next();
            check.measured = match (first, matches.next()) {
                (Some((idx, candidate)), None) => {
                    row.sample_index = Some(idx);
                    let proof = candidate.prove(&check.text);
                    row.verified = proof.usable;
                    if row.verified {
                        passed += 1;
                    }
                    proof.measured
                }
                (None, _) => "No saved samples for this request.".into(),
                _ => "Multiple sample sets match this request. Select one set for review.".into(),
            };
        }
        self.notice = Some(format!(
            "{passed} of {} checks matched the supplied samples.",
            self.checks.len()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_login_panel_deduplicates_trimmed_exclusions() {
        let mut panel = ApplicationLoginPanel::default();
        panel.add_exclusions([
            " /logout ".into(),
            "/logout".into(),
            "".into(),
            "/signout".into(),
        ]);
        assert_eq!(
            panel.avoid,
            vec!["/logout".to_owned(), "/signout".to_owned()]
        );
    }
}
