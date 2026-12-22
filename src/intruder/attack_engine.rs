//! Multi-threaded Intruder attack execution engine (from `intruder.AttackEngine`).

use crate::core::{bytes::bytes, http_message::HttpMessage, http_service::HttpService};
use crate::intruder::{
    attack_file::{Cell, SavedResult},
    attack_type::AttackType,
    positions_panel::MARK,
    response_grep::{MatchRule, PayloadGrepRule, ResponseGrep},
};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_REQUESTS: usize = 1_000_000;

/// How much of a payload is kept in a result when full payloads are not stored.
pub const PAYLOAD_KEPT: usize = 100;

/// The payload as a result keeps it: whole, or its first [`PAYLOAD_KEPT`] characters
/// and a mark that more followed.
pub fn stored_payload(payload: Option<&str>, full: bool) -> Option<String> {
    let payload = payload?;
    if full || payload.chars().count() <= PAYLOAD_KEPT {
        return Some(payload.to_owned());
    }
    let mut out: String = payload.chars().take(PAYLOAD_KEPT).collect();
    out.push('…');
    Some(out)
}

/// Per-attack execution options (from `AttackEngine.Options`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackOptions {
    pub baseline_request: bool,
    pub store_requests: bool,
    pub store_responses: bool,
    pub store_full_payloads: bool,
    pub save_to_project: bool,
    pub dos_mode: bool,
    pub retries: usize,
    pub retry_pause_ms: u64,
    pub redirects: String,
    pub cookies_in_redirects: bool,
    pub keep_alive: Option<bool>,
    pub set_connection_header: bool,
    pub update_content_length: bool,
    pub auto_pause: bool,
    pub pause_on_missing: bool,
    pub pause_expressions: Vec<String>,
    pub pause_regex: bool,
    pub pause_case_sensitive: bool,
}

impl Default for AttackOptions {
    fn default() -> Self {
        Self {
            baseline_request: false,
            store_requests: true,
            store_responses: true,
            store_full_payloads: false,
            save_to_project: false,
            dos_mode: false,
            retries: 0,
            retry_pause_ms: 2000,
            redirects: "always".to_string(),
            cookies_in_redirects: false,
            keep_alive: None,
            set_connection_header: true,
            update_content_length: true,
            auto_pause: false,
            pause_on_missing: false,
            pause_expressions: Vec::new(),
            pause_regex: false,
            pause_case_sensitive: false,
        }
    }
}

/// Result returned by an `AttackTransport` for one HTTP exchange.
#[derive(Clone, Default)]
pub struct AttackHttpResult {
    pub response: Option<HttpMessage>,
    pub error: String,
    pub remote_ip: String,
    pub sent_at: i64,
    pub first_byte_millis: i64,
}

impl AttackHttpResult {
    pub fn ok(&self) -> bool {
        self.error.is_empty() && self.response.is_some()
    }
}

/// Pluggable HTTP transport for Intruder attacks.
pub trait AttackTransport: Send + Sync {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        opts: &AttackOptions,
    ) -> AttackHttpResult;
}

/// Callback sink receiving live attack progress and results.
pub trait AttackSink: Send + Sync {
    fn set_total(&self, total: usize);
    fn add_result(&self, result: SavedResult);
    fn auto_paused(&self, request_number: i32);
    fn completed(&self) {}
    fn finished(&self);
}

#[derive(Debug, Clone)]
pub struct Combo {
    pub values: Vec<Option<String>>,
    pub label: String,
}

/// Executes an Intruder attack across a pool of worker threads.
pub struct AttackEngine {
    pub service: HttpService,
    pub marked_text: String,
    pub positions: usize,
    pub attack_type: AttackType,
    pub payloads_per_set: Vec<Vec<String>>,
    pub threads: usize,
    pub throttle_ms: u64,
    pub grep: ResponseGrep,
    pub opts: AttackOptions,
    paused: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    pause_grep: Mutex<Option<ResponseGrep>>,
}

impl AttackEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        service: HttpService,
        marked_text: String,
        positions: usize,
        attack_type: AttackType,
        payloads_per_set: Vec<Vec<String>>,
        threads: usize,
        throttle_ms: u64,
        grep: ResponseGrep,
        opts: AttackOptions,
    ) -> Self {
        Self {
            service,
            marked_text,
            positions,
            attack_type,
            payloads_per_set,
            threads: threads.max(1),
            throttle_ms,
            grep,
            opts,
            paused: Arc::new(AtomicBool::new(false)),
            stopped: Arc::new(AtomicBool::new(false)),
            pause_grep: Mutex::new(None),
        }
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Expands all attack combinations according to `attack_type`, capped at `MAX_REQUESTS`.
    pub fn build_combos(&self) -> Vec<Combo> {
        let mut out = Vec::new();
        if self.positions == 0 || self.payloads_per_set.is_empty() {
            return out;
        }

        match self.attack_type {
            AttackType::Sniper => {
                for p in 0..self.positions {
                    if out.len() >= MAX_REQUESTS {
                        break;
                    }
                    let set_idx = if self.payloads_per_set.len() == self.positions {
                        p
                    } else {
                        0
                    };
                    if let Some(set) = self.payloads_per_set.get(set_idx) {
                        for payload in set {
                            if out.len() >= MAX_REQUESTS {
                                break;
                            }
                            let mut values = vec![None; self.positions];
                            values[p] = Some(payload.clone());
                            out.push(Combo {
                                values,
                                label: payload.clone(),
                            });
                        }
                    }
                }
            }
            AttackType::BatteringRam => {
                if let Some(set) = self.payloads_per_set.first() {
                    for payload in set {
                        if out.len() >= MAX_REQUESTS {
                            break;
                        }
                        let values = vec![Some(payload.clone()); self.positions];
                        out.push(Combo {
                            values,
                            label: payload.clone(),
                        });
                    }
                }
            }
            AttackType::Pitchfork => {
                let n = (0..self.positions)
                    .filter_map(|p| self.payloads_per_set.get(p).map(Vec::len))
                    .min()
                    .unwrap_or(0);
                for i in 0..n {
                    if out.len() >= MAX_REQUESTS {
                        break;
                    }
                    let mut values = Vec::with_capacity(self.positions);
                    let mut labels = Vec::with_capacity(self.positions);
                    for p in 0..self.positions {
                        let v = self.payloads_per_set[p][i].clone();
                        labels.push(v.clone());
                        values.push(Some(v));
                    }
                    out.push(Combo {
                        values,
                        label: labels.join(", "),
                    });
                }
            }
            AttackType::ClusterBomb => {
                if (0..self.positions)
                    .any(|p| self.payloads_per_set.get(p).is_none_or(Vec::is_empty))
                {
                    return out;
                }
                let mut idx = vec![0usize; self.positions];
                while out.len() < MAX_REQUESTS {
                    let mut values = Vec::with_capacity(self.positions);
                    let mut labels = Vec::with_capacity(self.positions);
                    for p in 0..self.positions {
                        let v = self.payloads_per_set[p][idx[p]].clone();
                        labels.push(v.clone());
                        values.push(Some(v));
                    }
                    out.push(Combo {
                        values,
                        label: labels.join(", "),
                    });

                    let mut p = self.positions;
                    while p > 0 {
                        p -= 1;
                        idx[p] += 1;
                        if idx[p] < self.payloads_per_set[p].len() {
                            break;
                        }
                        idx[p] = 0;
                        if p == 0 {
                            return out;
                        }
                    }
                }
            }
        }
        out
    }

    /// Total combinations that will be executed (excluding optional baseline),
    /// computed without materializing a `Vec<Combo>`.
    pub fn combo_count(&self) -> usize {
        if self.positions == 0 || self.payloads_per_set.is_empty() {
            return 0;
        }
        let raw = match self.attack_type {
            AttackType::Sniper => {
                let mut total = 0usize;
                for p in 0..self.positions {
                    let set_idx = if self.payloads_per_set.len() == self.positions {
                        p
                    } else {
                        0
                    };
                    if let Some(set) = self.payloads_per_set.get(set_idx) {
                        total = total.saturating_add(set.len());
                    }
                }
                total
            }
            AttackType::BatteringRam => self.payloads_per_set.first().map_or(0, Vec::len),
            AttackType::Pitchfork => (0..self.positions)
                .filter_map(|p| self.payloads_per_set.get(p).map(Vec::len))
                .min()
                .unwrap_or(0),
            AttackType::ClusterBomb => {
                let mut total = 1usize;
                for p in 0..self.positions {
                    let len = self.payloads_per_set.get(p).map_or(0, Vec::len);
                    if len == 0 {
                        return 0;
                    }
                    total = total.saturating_mul(len);
                }
                total
            }
        };
        raw.min(MAX_REQUESTS)
    }

    /// Computes one attack combination on demand by index, avoiding upfront
    /// `Vec<Combo>` allocation on huge fuzzing/bruteforce wordlists.
    fn combo_at(&self, mut index: usize) -> Option<Combo> {
        match self.attack_type {
            AttackType::Sniper => {
                for p in 0..self.positions {
                    let set_idx = if self.payloads_per_set.len() == self.positions {
                        p
                    } else {
                        0
                    };
                    let set = self.payloads_per_set.get(set_idx)?;
                    if index < set.len() {
                        let payload = set[index].clone();
                        let mut values = vec![None; self.positions];
                        values[p] = Some(payload.clone());
                        return Some(Combo {
                            values,
                            label: payload,
                        });
                    }
                    index -= set.len();
                }
                None
            }
            AttackType::BatteringRam => {
                let payload = self.payloads_per_set.first()?.get(index)?.clone();
                Some(Combo {
                    values: vec![Some(payload.clone()); self.positions],
                    label: payload,
                })
            }
            AttackType::Pitchfork => {
                let mut values = Vec::with_capacity(self.positions);
                let mut labels = Vec::with_capacity(self.positions);
                for p in 0..self.positions {
                    let v = self.payloads_per_set.get(p)?.get(index)?.clone();
                    labels.push(v.clone());
                    values.push(Some(v));
                }
                Some(Combo {
                    values,
                    label: labels.join(", "),
                })
            }
            AttackType::ClusterBomb => {
                let mut values = vec![None; self.positions];
                let mut rem = index;
                for p in (0..self.positions).rev() {
                    let set = self.payloads_per_set.get(p)?;
                    if set.is_empty() {
                        return None;
                    }
                    let slot = rem % set.len();
                    rem /= set.len();
                    values[p] = Some(set[slot].clone());
                }
                if rem != 0 {
                    return None;
                }
                let label = values
                    .iter()
                    .filter_map(|v| v.as_deref())
                    .collect::<Vec<_>>()
                    .join(", ");
                Some(Combo { values, label })
            }
        }
    }

    fn sleep_interruptible(&self, total_ms: u64) {
        let mut waited = 0u64;
        while waited < total_ms && !self.is_stopped() {
            let slice = (total_ms - waited).min(50);
            thread::sleep(Duration::from_millis(slice));
            waited = waited.saturating_add(slice);
        }
    }

    /// Runs the attack synchronously across `self.threads` worker threads using
    /// lazy index-based combo generation, delivering results to `sink`.
    pub fn run(&self, transport: &dyn AttackTransport, sink: &dyn AttackSink) {
        let combo_total = self.combo_count();
        let total = combo_total.saturating_add(usize::from(self.opts.baseline_request));
        sink.set_total(total);
        if total == 0 {
            sink.finished();
            return;
        }

        let start_num: i32 = if self.opts.baseline_request { 0 } else { 1 };
        let next_idx = AtomicUsize::new(0);
        let workers = self.threads.min(total).max(1);

        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while !self.is_stopped() {
                        let idx = next_idx.fetch_add(1, Ordering::AcqRel);
                        if idx >= total {
                            break;
                        }
                        let combo = if self.opts.baseline_request {
                            if idx == 0 {
                                Combo {
                                    values: vec![None; self.positions],
                                    label: String::new(),
                                }
                            } else {
                                let Some(c) = self.combo_at(idx - 1) else {
                                    continue;
                                };
                                c
                            }
                        } else {
                            let Some(c) = self.combo_at(idx) else {
                                continue;
                            };
                            c
                        };
                        let number =
                            start_num.saturating_add(i32::try_from(idx).unwrap_or(i32::MAX));
                        self.run_one(number, &combo, transport, sink);
                    }
                });
            }
        });
        sink.finished();
    }

    fn run_one(
        &self,
        number: i32,
        combo: &Combo,
        transport: &dyn AttackTransport,
        sink: &dyn AttackSink,
    ) {
        while self.is_paused() && !self.is_stopped() {
            thread::sleep(Duration::from_millis(50));
        }
        if self.is_stopped() {
            return;
        }
        if self.throttle_ms > 0 {
            self.sleep_interruptible(self.throttle_ms);
            if self.is_stopped() {
                return;
            }
        }

        let substituted = substitute(&self.marked_text, &combo.values);
        let mut req = HttpMessage::new(bytes(&substituted));
        if self.opts.set_connection_header {
            let keep = self.opts.keep_alive.unwrap_or(true);
            req.set_header("Connection", if keep { "keep-alive" } else { "close" });
        }
        if self.opts.update_content_length {
            req.update_content_length();
        }

        let t0 = Instant::now();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let mut res = transport.send(&self.service, &req, &self.opts);
        for _ in 0..self.opts.retries {
            if res.ok() || self.is_stopped() {
                break;
            }
            if self.opts.retry_pause_ms > 0 {
                self.sleep_interruptible(self.opts.retry_pause_ms);
                if self.is_stopped() {
                    break;
                }
            }
            res = transport.send(&self.service, &req, &self.opts);
        }
        let ms = t0.elapsed().as_millis().min(i64::MAX as u128) as i64;

        let resp_ref = if res.ok() {
            res.response.as_ref()
        } else {
            None
        };
        let status = resp_ref.map_or(0, |m| i32::from(m.status_code()));
        let length = resp_ref.map_or(0, |m| i64::try_from(m.len()).unwrap_or(i64::MAX));
        let error = if res.ok() {
            String::new()
        } else {
            res.error.clone()
        };
        let extra = self.grep.evaluate(resp_ref, &combo.values);

        if !self.opts.dos_mode {
            sink.add_result(SavedResult {
                number,
                payload: stored_payload(Some(&combo.label), self.opts.store_full_payloads),
                service: Some(self.service.clone()),
                request: self.opts.store_requests.then_some(req),
                response: if self.opts.store_responses {
                    resp_ref.cloned()
                } else {
                    None
                },
                status,
                length,
                millis: ms,
                sent_at: if res.sent_at > 0 { res.sent_at } else { now_ms },
                first_byte: res.first_byte_millis,
                error,
                extra,
                comment: String::new(),
            });
        }
        sink.completed();

        if self.opts.auto_pause
            && !self.is_paused()
            && self.grep_flagged(resp_ref) == !self.opts.pause_on_missing
            && self
                .paused
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            sink.auto_paused(number);
        }
    }

    fn grep_flagged(&self, resp: Option<&HttpMessage>) -> bool {
        let Some(r) = resp else {
            return false;
        };
        let Ok(mut guard) = self.pause_grep.lock() else {
            return false;
        };
        let grep = guard.get_or_insert_with(|| {
            ResponseGrep::new(
                MatchRule {
                    expressions: self.opts.pause_expressions.clone(),
                    regex: self.opts.pause_regex,
                    case_sensitive: self.opts.pause_case_sensitive,
                    exclude_headers: false,
                },
                Vec::new(),
                PayloadGrepRule::default(),
            )
        });
        grep.evaluate(Some(r), &[])
            .into_iter()
            .any(|cell| matches!(cell, Cell::Flag(true)))
    }
}

/// Replaces each `§...§` region in `marked` with the corresponding payload value (or its base text).
pub fn substitute(marked: &str, values: &[Option<String>]) -> String {
    let mut out = String::with_capacity(marked.len());
    let mut rest = marked;
    let mut pos = 0usize;

    while let Some(start) = rest.find(MARK) {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + MARK.len_utf8()..];
        let Some(end) = after_start.find(MARK) else {
            out.push_str(after_start);
            return out;
        };
        let base = &after_start[..end];
        let replacement = values.get(pos).and_then(|v| v.as_deref()).unwrap_or(base);
        out.push_str(replacement);
        pos += 1;
        rest = &after_start[end + MARK.len_utf8()..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockAttack;
    impl AttackTransport for MockAttack {
        fn send(
            &self,
            _service: &HttpService,
            request: &HttpMessage,
            _opts: &AttackOptions,
        ) -> AttackHttpResult {
            let body = String::from_utf8_lossy(request.raw());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            AttackHttpResult {
                response: Some(HttpMessage::new(resp.into_bytes())),
                ..Default::default()
            }
        }
    }

    struct VecSink(Mutex<Vec<SavedResult>>);
    impl AttackSink for VecSink {
        fn set_total(&self, _total: usize) {}
        fn add_result(&self, result: SavedResult) {
            if let Ok(mut g) = self.0.lock() {
                g.push(result);
            }
        }
        fn auto_paused(&self, _request_number: i32) {}
        fn finished(&self) {}
    }

    #[test]
    fn attack_engine_sniper_and_substitute_work() {
        let engine = AttackEngine::new(
            HttpService::new("example.com", 80, false),
            "GET /?a=§1§&b=§2§ HTTP/1.1\r\n\r\n".into(),
            2,
            AttackType::Sniper,
            vec![vec!["x".into(), "y".into()]],
            4,
            0,
            ResponseGrep::none(),
            AttackOptions {
                baseline_request: true,
                ..AttackOptions::default()
            },
        );
        let sink = VecSink(Mutex::new(Vec::new()));
        engine.run(&MockAttack, &sink);
        let results = sink.0.lock().expect("lock");
        assert_eq!(results.len(), 5); // 1 baseline + 2 positions * 2 payloads
        // Baseline request always receives number 0 regardless of worker scheduling.
        let baseline = results.iter().find(|r| r.number == 0).expect("baseline #0");
        assert_eq!(baseline.payload.as_deref(), Some(""));
        let req_raw = baseline.request.as_ref().expect("stored request").raw();
        assert!(req_raw.starts_with(b"GET /?a=1&b=2 "));
    }

    #[test]
    fn lazy_combo_at_matches_build_combos_for_all_attack_types() {
        for kind in [
            AttackType::Sniper,
            AttackType::BatteringRam,
            AttackType::Pitchfork,
            AttackType::ClusterBomb,
        ] {
            let engine = AttackEngine::new(
                HttpService::new("example.com", 80, false),
                "GET /?a=§1§&b=§2§ HTTP/1.1\r\n\r\n".into(),
                2,
                kind,
                vec![vec!["a".into(), "b".into()], vec!["1".into(), "2".into(), "3".into()]],
                1,
                0,
                ResponseGrep::none(),
                AttackOptions::default(),
            );
            let eager = engine.build_combos();
            assert_eq!(engine.combo_count(), eager.len(), "count mismatch for {kind:?}");
            for (i, expected) in eager.iter().enumerate() {
                let got = engine.combo_at(i).expect("combo_at");
                assert_eq!(got.values, expected.values, "values mismatch for {kind:?} idx {i}");
                assert_eq!(got.label, expected.label, "label mismatch for {kind:?} idx {i}");
            }
            assert!(engine.combo_at(eager.len()).is_none());
        }
    }

    #[test]
    fn interruptible_sleep_exits_promptly_on_stop() {
        let engine = Arc::new(AttackEngine::new(
            HttpService::new("example.com", 80, false),
            "GET /?a=§1§ HTTP/1.1\r\n\r\n".into(),
            1,
            AttackType::Sniper,
            vec![vec!["x".into()]],
            1,
            5_000,
            ResponseGrep::none(),
            AttackOptions::default(),
        ));
        let stop_bg = Arc::clone(&engine);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            stop_bg.stop();
        });
        let started = Instant::now();
        engine.sleep_interruptible(5_000);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
