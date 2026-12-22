//! The saved report container from race.RaceReport.
use super::{
    outcome::{Outcome, OutcomeStatus},
    round::{Round, RoundSummary},
};
use std::cmp::Ordering;

#[derive(Clone, Default)]
pub struct RaceReport {
    pub rounds: Vec<Round>,
    pub cancelled: bool,
}

/// Overall state of an executed `RaceReport`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportStatus {
    Empty,
    Completed,
    Cancelled,
    HasFailures,
}

/// Flattened duration-sortable view row preserving exact round and origin order.
#[derive(Clone, Copy)]
pub struct DurationEntry<'a> {
    pub round: i32,
    pub origin_pos: usize,
    pub outcome: &'a Outcome,
    pub status: OutcomeStatus,
    pub duration_millis: Option<i64>,
}

impl RaceReport {
    pub fn round(&self, number: i32) -> Option<&Round> {
        self.rounds.iter().find(|r| r.number == number)
    }

    pub fn summaries(&self) -> Vec<RoundSummary> {
        self.rounds.iter().map(Round::summary).collect()
    }

    pub fn status(&self) -> ReportStatus {
        if self.rounds.is_empty() || self.rounds.iter().all(|r| r.outcomes.is_empty()) {
            return if self.cancelled {
                ReportStatus::Cancelled
            } else {
                ReportStatus::Empty
            };
        }
        if self.cancelled {
            return ReportStatus::Cancelled;
        }
        let any_non_ok = self
            .rounds
            .iter()
            .flat_map(|r| r.outcomes.iter())
            .any(|o| o.status() != OutcomeStatus::Answered);
        if any_non_ok {
            ReportStatus::HasFailures
        } else {
            ReportStatus::Completed
        }
    }

    /// Returns all outcomes sorted by measured duration (`Some(ms)` ascending), then unmeasured
    /// failed/empty entries (`None`), breaking ties by `(round_number, origin_pos)`.
    pub fn outcomes_by_duration(&self) -> Vec<DurationEntry<'_>> {
        let mut entries: Vec<DurationEntry<'_>> = self
            .rounds
            .iter()
            .flat_map(|round| {
                round
                    .outcomes
                    .iter()
                    .enumerate()
                    .map(|(origin_pos, outcome)| DurationEntry {
                        round: if outcome.round > 0 {
                            outcome.round
                        } else {
                            round.number
                        },
                        origin_pos,
                        outcome,
                        status: outcome.status(),
                        duration_millis: outcome.measured_millis(),
                    })
            })
            .collect();

        entries.sort_by(|a, b| match (a.duration_millis, b.duration_millis) {
            (Some(da), Some(db)) => da
                .cmp(&db)
                .then_with(|| a.round.cmp(&b.round))
                .then_with(|| a.origin_pos.cmp(&b.origin_pos)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => a
                .round
                .cmp(&b.round)
                .then_with(|| a.origin_pos.cmp(&b.origin_pos)),
        });
        entries
    }
}
