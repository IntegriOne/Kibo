//! Timed row predicate from script.FilterRun.
use super::{
    api::{http_request_response::HttpRequestResponse, utilities::Utilities},
    filter_fn::FilterFn,
    script_runner::{self, ScriptRunner},
};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

static RUNNER: LazyLock<ScriptRunner> =
    LazyLock::new(|| ScriptRunner::with_grace(Duration::from_secs(1), Duration::from_millis(100)));

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Shown,
    Hidden,
    Timeout,
}
pub fn limit_seconds() -> u64 {
    RUNNER.timeout_seconds()
}
pub fn matches(
    filter: Arc<dyn FilterFn>,
    exchange: HttpRequestResponse,
    utilities: Utilities,
) -> Outcome {
    let ran = RUNNER.call(
        move |cancel| filter.matches(&exchange, &utilities.with_cancellation(cancel)),
        || false,
    );
    match (ran.outcome, ran.result) {
        (script_runner::Outcome::Done, Some(Ok(true))) => Outcome::Shown,
        (script_runner::Outcome::Done, _) => Outcome::Hidden,
        _ => Outcome::Timeout,
    }
}
