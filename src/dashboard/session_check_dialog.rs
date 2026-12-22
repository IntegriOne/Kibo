//! Compare explicitly supplied session archives from SessionCheckDialog.
use crate::engine::scan_auth::{Candidate, Check, Proof};
use std::{borrow::Cow, collections::HashMap};

/// Maximum characters shown in the UI per message; verification still searches all of it.
pub const SHOWN: usize = 400_000;
const TRUNCATED_NOTICE: &str =
    "\n\n[The rest of this response is not displayed. All of it is searched for the text.]";

pub fn display_response(text: &str) -> Cow<'_, str> {
    let mut units = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        units += ch.len_utf16();
        if units > SHOWN {
            let mut out = String::with_capacity(byte_idx + TRUNCATED_NOTICE.len());
            out.push_str(&text[..byte_idx]);
            out.push_str(TRUNCATED_NOTICE);
            return Cow::Owned(out);
        }
    }
    Cow::Borrowed(text)
}

fn disambiguated_labels(candidates: &[Candidate]) -> Vec<String> {
    let base: Vec<String> = candidates.iter().map(Candidate::label).collect();
    let mut totals: HashMap<&str, usize> = HashMap::new();
    for label in &base {
        *totals.entry(label.as_str()).or_default() += 1;
    }
    let mut seen: HashMap<&str, usize> = HashMap::new();
    base.iter()
        .map(|label| {
            let total = totals.get(label.as_str()).copied().unwrap_or(0);
            if total > 1 {
                let ord = seen.entry(label.as_str()).or_default();
                *ord += 1;
                format!("{label} (#{ord})")
            } else {
                label.clone()
            }
        })
        .collect()
}

pub enum Decision {
    Open,
    Cancel,
    Accept(Check),
}

pub struct SessionCheckDialog {
    candidates: Vec<Candidate>,
    labels: Vec<String>,
    folded: Vec<String>,
    visible: Vec<usize>,
    query: String,
    selected: Option<usize>,
    sample: usize,
    without: bool,
    text: String,
    proof: Option<Proof>,
    verified_for: Option<(usize, String)>,
    edited_after_verify: bool,
    accepted_sample: Option<usize>,
    revision: u64,
}
impl SessionCheckDialog {
    pub fn new(candidates: Vec<Candidate>) -> Self {
        let labels = disambiguated_labels(&candidates);
        let folded = labels.iter().map(|s| s.to_lowercase()).collect();
        let visible = (0..labels.len()).collect();
        Self {
            candidates,
            labels,
            folded,
            visible,
            query: String::new(),
            selected: None,
            sample: 0,
            without: false,
            text: String::new(),
            proof: None,
            verified_for: None,
            edited_after_verify: false,
            accepted_sample: None,
            revision: 0,
        }
    }
    pub fn selected_candidate(&self) -> Option<usize> {
        self.selected
    }
    pub fn accepted_candidate(&self) -> Option<usize> {
        self.accepted_sample
    }
    pub fn set_candidates(&mut self, candidates: Vec<Candidate>) {
        self.labels = disambiguated_labels(&candidates);
        self.folded = self.labels.iter().map(|s| s.to_lowercase()).collect();
        self.candidates = candidates;
        self.selected = None;
        self.sample = 0;
        self.without = false;
        self.text.clear();
        self.proof = None;
        self.verified_for = None;
        self.edited_after_verify = false;
        self.accepted_sample = None;
        self.filter();
        self.revision = self.revision.wrapping_add(1);
    }
    fn select(&mut self, index: Option<usize>) {
        let valid = index.filter(|&i| i < self.candidates.len());
        if self.selected == valid {
            return;
        }
        self.selected = valid;
        self.sample = 0;
        self.without = false;
        self.text.clear();
        self.proof = None;
        self.verified_for = None;
        self.edited_after_verify = false;
        self.accepted_sample = None;
        self.revision = self.revision.wrapping_add(1);
    }
    fn filter(&mut self) {
        let query = self.query.to_lowercase();
        let words: Vec<_> = query.split_whitespace().collect();
        self.visible.clear();
        self.visible.extend(
            self.folded
                .iter()
                .enumerate()
                .filter_map(|(i, name)| words.iter().all(|word| name.contains(*word)).then_some(i)),
        );
        if self.selected.is_some_and(|i| !self.visible.contains(&i)) {
            self.select(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_check_dialog_truncates_overlong_display_text_safely() {
        let short = "short response";
        assert_eq!(display_response(short), short);
        let huge = "x".repeat(405_000);
        let shown = display_response(&huge);
        assert!(shown.len() < huge.len());
    }
}
