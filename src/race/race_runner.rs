//! Multi-round race coordinator (from `race.RaceRunner`).

use crate::race::round::Round;
use crate::race::{
    batch_sender::BatchSender,
    outcome::{CapturedResult, Outcome},
    race_report::RaceReport,
    race_request::{HttpMode, RaceRequest},
    release_strategy::ReleaseStrategy,
    rendezvous::Rendezvous,
    sender::Sender,
    start_together::StartTogether,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

/// Maximum number of requests allowed in a single race group.
pub const MAX_REQUESTS: usize = 30;

/// Runs synchronized request rounds using either a `BatchSender` (e.g. HTTP/2 single packet)
/// or per-request `ReleaseStrategy` holds (`LastByteRelease`, `StartTogether`).
pub struct RaceRunner {
    sender: Arc<dyn Sender>,
    batch: Option<Box<dyn BatchSender>>,
    fallback: Box<dyn ReleaseStrategy>,
    meet_millis: u64,
    answer_millis: u64,
    cancelled: Arc<AtomicBool>,
    active_rendezvous: Arc<Mutex<Option<Arc<Rendezvous>>>>,
}

impl RaceRunner {
    pub fn new(
        sender: Arc<dyn Sender>,
        batch: Option<Box<dyn BatchSender>>,
        fallback: Box<dyn ReleaseStrategy>,
        meet_millis: u64,
        answer_millis: u64,
    ) -> Self {
        Self {
            sender,
            batch,
            fallback,
            meet_millis,
            answer_millis,
            cancelled: Arc::new(AtomicBool::new(false)),
            active_rendezvous: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Aborts any active rendezvous and batch sender.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(batch) = self.batch.as_ref() {
            batch.cancel();
        }
        if let Ok(guard) = self.active_rendezvous.lock() {
            if let Some(rv) = guard.as_ref() {
                rv.abort();
            }
        }
    }

    /// Runs `rounds` synchronized race rounds, invoking `on_round` after each round completes.
    pub fn run(
        &self,
        requests: &[RaceRequest],
        rounds: usize,
        on_round: Option<&dyn Fn(&Round)>,
    ) -> RaceReport {
        let mut report = RaceReport::default();
        if requests.is_empty() || rounds == 0 {
            return report;
        }
        let capped = if requests.len() > MAX_REQUESTS {
            &requests[..MAX_REQUESTS]
        } else {
            requests
        };

        for round_num in 1..=rounds {
            if self.is_cancelled() {
                report.cancelled = true;
                break;
            }
            let round = self.run_round(round_num as i32, capped);
            if let Some(cb) = on_round {
                cb(&round);
            }
            report.rounds.push(round);
            if self.is_cancelled() {
                report.cancelled = true;
                break;
            }
        }
        report
    }

    fn run_round(&self, number: i32, requests: &[RaceRequest]) -> Round {
        let mut declined = String::new();
        if let Some(batch) = self.batch.as_ref() {
            if let Some(round) = batch.send(number, requests, self.answer_millis) {
                return round;
            }
            declined = batch.refusal();
        }

        let n = requests.len();
        let Ok(meeting) = Rendezvous::new(n, self.meet_millis) else {
            return Round {
                number,
                outcomes: Vec::new(),
                timed_out: false,
                spread_nanos: -1,
            };
        };
        let meeting = Arc::new(meeting);
        if let Ok(mut guard) = self.active_rendezvous.lock() {
            *guard = Some(Arc::clone(&meeting));
        }

        let start_together = StartTogether;
        let all_supported = requests
            .iter()
            .all(|rq| self.fallback.supports(rq.options.mode));
        let strategy: &dyn ReleaseStrategy = if all_supported {
            self.fallback.as_ref()
        } else {
            &start_together
        };

        let results: Arc<Mutex<Vec<Option<CapturedResult>>>> = Arc::new(Mutex::new(vec![None; n]));
        let errors: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(vec![None; n]));
        let started_nanos: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(vec![0; n]));
        let ended_nanos: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(vec![0; n]));
        let fell_back: Vec<bool> = requests
            .iter()
            .map(|rq| !self.fallback.supports(rq.options.mode) || !declined.is_empty())
            .collect();

        let origin = Instant::now();
        let mut handles = Vec::with_capacity(n);

        for (idx, rq) in requests.iter().enumerate() {
            let hold = strategy.hold(Arc::clone(&meeting), idx);
            let mut opt = rq.options.clone();
            if opt.writer.is_none() {
                opt.writer = hold.writer;
            }
            if opt.gate.is_none() {
                opt.gate = hold.gate;
            }

            let sender = Arc::clone(&self.sender);
            let service = rq.service.clone();
            let request = rq.request.clone();
            let meeting_ref = Arc::clone(&meeting);
            let results_ref = Arc::clone(&results);
            let errors_ref = Arc::clone(&errors);
            let started_ref = Arc::clone(&started_nanos);
            let ended_ref = Arc::clone(&ended_nanos);

            let err_on_fail = Arc::clone(&errors);
            let meeting_on_fail = Arc::clone(&meeting);
            match crate::core::resource_pool::spawn_managed(
                crate::core::resource_pool::ThreadClass::Io,
                format!("kibo-race-{idx}"),
                move || {
                    if let Ok(mut g) = started_ref.lock() {
                        g[idx] = origin.elapsed().as_nanos();
                    }
                    let res = sender.send(&service, &request, &opt);
                    let end_t = origin.elapsed().as_nanos();
                    if let Ok(mut g) = ended_ref.lock() {
                        g[idx] = end_t;
                    }
                    if !res.ok() && !res.error.is_empty() {
                        if let Ok(mut eg) = errors_ref.lock() {
                            eg[idx] = Some(res.error.clone());
                        }
                    }
                    if let Ok(mut rg) = results_ref.lock() {
                        rg[idx] = Some(res);
                    }
                    meeting_ref.withdraw(idx);
                },
            ) {
                Ok(handle) => handles.push(handle),
                Err(err) => {
                    if let Ok(mut eg) = err_on_fail.lock() {
                        eg[idx] = Some(format!("race worker spawn failed: {err}"));
                    }
                    meeting_on_fail.withdraw(idx);
                }
            }
        }

        for handle in handles {
            if handle.join().is_err() {
                // Worker panicked unexpectedly; outcomes without a result report an error below.
            }
        }

        if let Ok(mut guard) = self.active_rendezvous.lock() {
            *guard = None;
        }

        let res_vec = results.lock().map(|g| g.clone()).unwrap_or_default();
        let err_vec = errors.lock().map(|g| g.clone()).unwrap_or_default();
        let start_vec = started_nanos.lock().map(|g| g.clone()).unwrap_or_default();
        let end_vec = ended_nanos.lock().map(|g| g.clone()).unwrap_or_default();

        build_round(
            number,
            requests,
            res_vec,
            err_vec,
            &fell_back,
            &declined,
            &end_vec,
            &start_vec,
            &meeting,
            strategy.measures_release(),
            self.is_cancelled(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_round(
    number: i32,
    requests: &[RaceRequest],
    mut results: Vec<Option<CapturedResult>>,
    errors: Vec<Option<String>>,
    fell_back: &[bool],
    declined: &str,
    ended: &[u128],
    started: &[u128],
    meeting: &Rendezvous,
    measured: bool,
    cancelled: bool,
) -> Round {
    let n = requests.len();
    let mut by_end: Vec<usize> = (0..n).collect();
    by_end.sort_by_key(|&i| {
        let e = ended.get(i).copied().unwrap_or(0);
        if e == 0 { u128::MAX } else { e }
    });

    let mut order = vec![0i32; n];
    let mut rank = 0i32;
    for i in by_end {
        let e = ended.get(i).copied().unwrap_or(0);
        let ok = results
            .get(i)
            .and_then(|r| r.as_ref())
            .is_some_and(CapturedResult::ok);
        if e != 0 && ok {
            rank += 1;
            order[i] = rank;
        }
    }

    let mut outcomes = Vec::with_capacity(n);
    for i in 0..n {
        let mut res = results.get_mut(i).and_then(Option::take);
        if fell_back.get(i).copied().unwrap_or(false) {
            if let Some(ref mut r) = res {
                if r.ok() && !r.note.starts_with("Sent with start-together") {
                    let why = if declined.is_empty() {
                        String::new()
                    } else {
                        format!(": {declined}")
                    };
                    let note = format!("Sent with start-together, not a single packet{why}.");
                    if r.note.is_empty() {
                        r.note = note;
                    } else {
                        r.note.push(' ');
                        r.note.push_str(&note);
                    }
                }
            }
        }

        let err_str = if let Some(Some(e)) = errors.get(i) {
            e.clone()
        } else if let Some(ref r) = res {
            if !r.ok() {
                r.error.clone()
            } else {
                String::new()
            }
        } else if cancelled {
            "cancelled".to_string()
        } else {
            "no answer in time".to_string()
        };

        let s = started.get(i).copied().unwrap_or(0);
        let e = ended.get(i).copied().unwrap_or(0);
        let millis = if e == 0 || e < s {
            0
        } else {
            ((e - s) / 1_000_000) as i64
        };

        outcomes.push(Outcome {
            round: number,
            index: i as i32,
            label: requests[i].label.clone(),
            result: res,
            error: err_str,
            order: order[i],
            millis,
        });
    }

    let released = meeting.released_at();
    let mut min_r = u128::MAX;
    let mut max_r = 0u128;
    let mut stamped = 0usize;
    for t in released {
        if t != 0 {
            min_r = min_r.min(t);
            max_r = max_r.max(t);
            stamped += 1;
        }
    }
    let spread_nanos = if !measured || stamped < 2 {
        -1
    } else {
        (max_r - min_r).min(i64::MAX as u128) as i64
    };

    Round {
        number,
        outcomes,
        timed_out: meeting.timed_out(),
        spread_nanos,
    }
}

/// Helper to check whether a mode is HTTP/2.
pub fn is_http2(mode: HttpMode) -> bool {
    matches!(mode, HttpMode::Http2 | HttpMode::Http2IgnoreAlpn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{http_message::HttpMessage, http_service::HttpService};
    use crate::race::race_request::RaceSendOptions;

    struct MockSender;
    impl Sender for MockSender {
        fn send(
            &self,
            _service: &HttpService,
            _request: &HttpMessage,
            options: &RaceSendOptions,
        ) -> CapturedResult {
            if let Some(ref gate) = options.gate {
                if let Err(err) = gate() {
                    return CapturedResult {
                        error: err,
                        ..Default::default()
                    };
                }
            }
            CapturedResult {
                response: Some(HttpMessage::new(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec())),
                ..Default::default()
            }
        }
    }

    #[test]
    fn race_runner_completes_synchronized_round() {
        let runner = RaceRunner::new(
            Arc::new(MockSender),
            None,
            Box::new(StartTogether),
            1_000,
            1_000,
        );
        let svc = HttpService::new("example.com", 80, false);
        let req = HttpMessage::new(b"GET / HTTP/1.1\r\n\r\n".to_vec());
        let rqs = vec![
            RaceRequest::new("r1", svc.clone(), req.clone(), RaceSendOptions::default()),
            RaceRequest::new("r2", svc, req, RaceSendOptions::default()),
        ];
        let report = runner.run(&rqs, 1, None);
        assert!(!report.cancelled);
        assert_eq!(report.rounds.len(), 1);
        assert_eq!(report.rounds[0].outcomes.len(), 2);
        assert!(report.rounds[0].outcomes.iter().all(|o| o.answered()));
    }
}
