//! Timed custom column calculation from script.ColumnRun.
use super::{
    api::{http_request_response::HttpRequestResponse, utilities::Utilities},
    script_runner::{self, ScriptRunner},
    table_column_fn::TableColumnFn,
};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

static RUNNER: LazyLock<ScriptRunner> =
    LazyLock::new(|| ScriptRunner::with_grace(Duration::from_secs(1), Duration::from_millis(100)));

#[derive(Debug)]
pub enum Outcome {
    Done(Result<serde_json::Value, String>),
    Timeout,
}
pub fn limit_seconds() -> u64 {
    RUNNER.timeout_seconds()
}
pub fn value(
    column: Arc<dyn TableColumnFn>,
    exchange: HttpRequestResponse,
    utilities: Utilities,
) -> Outcome {
    let ran = RUNNER.call(
        move |cancel| column.column(&exchange, &utilities.with_cancellation(cancel)),
        || false,
    );
    match (ran.outcome, ran.result) {
        (script_runner::Outcome::Done, Some(value)) => Outcome::Done(value),
        _ => Outcome::Timeout,
    }
}
