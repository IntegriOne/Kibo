//! Archived round metadata from race.Round.
use super::outcome::{Outcome, OutcomeStatus};

/// Aggregated state for one round of batch results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundStatus {
    Empty,
    Completed,
    PartialFailure,
    Failed,
}

/// Offline per-round summary preserving counts, failure tally, and measured duration bounds.
#[derive(Clone, Debug, PartialEq)]
pub struct RoundSummary {
    pub round: i32,
    pub status: RoundStatus,
    pub total: usize,
    pub answered: usize,
    pub failed: usize,
    pub empty: usize,
    pub timed_out: bool,
    pub spread_millis: f64,
    pub min_millis: Option<i64>,
    pub max_millis: Option<i64>,
}

#[derive(Clone)]
pub struct Round {
    pub number: i32,
    pub outcomes: Vec<Outcome>,
    pub timed_out: bool,
    pub spread_nanos: i64,
}

impl Round {
    /// The original implementation uses -1 for a missing measurement in either unit.
    pub fn spread_millis(&self) -> f64 {
        if self.spread_nanos < 0 {
            -1.0
        } else {
            self.spread_nanos as f64 / 1_000_000.0
        }
    }

    pub fn select_outcome(&self, index: i32) -> Option<&Outcome> {
        self.outcomes.iter().find(|o| o.index == index)
    }

    pub fn summary(&self) -> RoundSummary {
        let mut answered = 0usize;
        let mut failed = 0usize;
        let mut empty = 0usize;
        let mut min_millis: Option<i64> = None;
        let mut max_millis: Option<i64> = None;

        for outcome in &self.outcomes {
            match outcome.status() {
                OutcomeStatus::Answered => {
                    answered += 1;
                    if let Some(ms) = outcome.measured_millis() {
                        min_millis = Some(min_millis.map_or(ms, |cur| cur.min(ms)));
                        max_millis = Some(max_millis.map_or(ms, |cur| cur.max(ms)));
                    }
                }
                OutcomeStatus::Failed => failed += 1,
                OutcomeStatus::Empty => empty += 1,
            }
        }

        let total = self.outcomes.len();
        let status = if total == 0 || (answered == 0 && failed == 0) {
            RoundStatus::Empty
        } else if failed == 0 && empty == 0 {
            RoundStatus::Completed
        } else if answered > 0 {
            RoundStatus::PartialFailure
        } else {
            RoundStatus::Failed
        };

        RoundSummary {
            round: self.number,
            status,
            total,
            answered,
            failed,
            empty,
            timed_out: self.timed_out,
            spread_millis: self.spread_millis(),
            min_millis,
            max_millis,
        }
    }
}
