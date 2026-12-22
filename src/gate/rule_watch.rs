//! Reconstruct the progress of a saved audit from gate.RuleWatch.
use super::rule_steps::{self, RuleSteps};
use crate::core::rule_progress::Rule;
use std::collections::{HashMap, HashSet};

fn sanitize_tsv_field(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if matches!(
                ch,
                '\t' | '\n' | '\r' | '\u{000b}' | '\u{000c}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
            ) {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

#[derive(Default)]
pub struct RuleWatch {
    pub steps: RuleSteps,
    missed: HashMap<String, HashSet<i32>>,
    unsure: bool,
}

impl RuleWatch {
    /// Rows with nonzero progress before recording began may lack their first events.
    pub fn from_snapshot<'a>(initial: impl IntoIterator<Item = (&'a str, i32, i32)>) -> Self {
        let mut watch = Self::default();
        for (site, id, progress) in initial {
            if progress > 0 {
                watch.missed.entry(site.into()).or_default().insert(id);
            } else if progress < 0 {
                watch.unsure = true;
            }
        }
        watch
    }

    pub fn mark_incomplete(&mut self) {
        self.unsure = true;
    }

    pub fn is_incomplete(&self) -> bool {
        self.unsure || self.steps.full()
    }

    pub fn has_missed(&self, site: &str, id: i32) -> bool {
        self.is_incomplete() || self.missed.get(site).is_some_and(|ids| ids.contains(&id))
    }

    /// Ignore unrelated log lines, just as the original progress listener does.
    pub fn host_progress(&self, line: &str) {
        if let Some((name, address)) = rule_steps::parse(line) {
            self.steps.started(name, address);
        }
    }

    /// Export the seven fields consumed by the local rule progress viewer.
    /// Keep sites in first-seen order and each site's completed, running and
    /// pending rows in their original order within each group.
    pub fn rules(&self, rows: &[Rule]) -> String {
        let mut groups: Vec<[Vec<&Rule>; 3]> = Vec::new();
        let mut positions = HashMap::new();
        for row in rows {
            let state = match row.state {
                'C' => 0,
                'R' => 1,
                'P' => 2,
                _ => continue,
            };
            let index = *positions.entry(row.site.as_str()).or_insert_with(|| {
                let index = groups.len();
                groups.push(Default::default());
                index
            });
            groups[index][state].push(row);
        }
        let lost = self.is_incomplete();
        let mut output = String::new();
        for row in groups.into_iter().flatten().flatten() {
            if !output.is_empty() {
                output.push('\n');
            }
            let missed = lost
                || row.missed
                || self
                    .missed
                    .get(&row.site)
                    .is_some_and(|ids| ids.contains(&row.id));
            output.push_str(&sanitize_tsv_field(&row.site));
            output.push('\t');
            output.push_str(&row.id.to_string());
            output.push('\t');
            output.push(if row.per_site { 'H' } else { 'A' });
            output.push('\t');
            output.push(row.state);
            output.push('\t');
            output.push(if row.skipped { '1' } else { '0' });
            output.push('\t');
            output.push(if missed { '1' } else { '0' });
            output.push('\t');
            output.push_str(&sanitize_tsv_field(&row.name));
        }
        output
    }
}

#[derive(Default)]
pub struct ArchiveWatches {
    by_scan: HashMap<i32, RuleWatch>,
}

impl ArchiveWatches {
    pub fn of(&mut self, id: i32, initial: impl FnOnce() -> RuleWatch) -> &mut RuleWatch {
        self.by_scan.entry(id).or_insert_with(initial)
    }

    pub fn remove(&mut self, id: i32) -> Option<RuleWatch> {
        self.by_scan.remove(&id)
    }

    pub fn retain(&mut self, current: &HashSet<i32>) {
        self.by_scan.retain(|id, _| current.contains(id));
    }

    pub fn retain_ids(&mut self, current: impl IntoIterator<Item = i32>) {
        let keep: HashSet<i32> = current.into_iter().collect();
        self.retain(&keep);
    }

    pub fn clear(&mut self) {
        self.by_scan.clear();
    }

    pub fn len(&self) -> usize {
        self.by_scan.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_scan.is_empty()
    }

    pub fn get(&self, id: i32) -> Option<&RuleWatch> {
        self.by_scan.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_tracks_missed_and_exports_sanitized_tsv_in_group_order() {
        let watch = RuleWatch::from_snapshot([("http://a.test", 10, 50)]);
        assert!(watch.has_missed("http://a.test", 10));
        assert!(!watch.has_missed("http://a.test", 11));

        let rows = vec![
            Rule {
                site: "http://a.test".into(),
                id: 10,
                per_site: true,
                state: 'P',
                skipped: false,
                missed: false,
                name: "Pending\tRule".into(),
            },
            Rule {
                site: "http://a.test".into(),
                id: 11,
                per_site: false,
                state: 'C',
                skipped: false,
                missed: false,
                name: "Done\nRule".into(),
            },
        ];
        let tsv = watch.rules(&rows);
        let lines: Vec<_> = tsv.lines().collect();
        assert_eq!(lines.len(), 2);
        // Completed before Pending within site group
        assert_eq!(lines[0], "http://a.test\t11\tA\tC\t0\t0\tDone Rule");
        assert_eq!(lines[1], "http://a.test\t10\tH\tP\t0\t1\tPending Rule");
    }

    #[test]
    fn archive_watches_retains_and_clears_scans() {
        let mut watches = ArchiveWatches::default();
        watches.of(1, RuleWatch::default);
        watches.of(2, RuleWatch::default);
        assert_eq!(watches.len(), 2);
        watches.retain_ids([2]);
        assert_eq!(watches.len(), 1);
        assert!(watches.get(1).is_none());
        assert!(watches.get(2).is_some());
    }
}
