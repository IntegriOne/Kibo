//! Single-action execution and output from script.ScriptEngine.
//! Source compilation is supplied by the library backend.
use super::{
    api::{
        http_request::HttpRequest, http_request_response::HttpRequestResponse,
        http_response::HttpResponse, utilities::Utilities,
    },
    compiled::Compiled,
    custom_action_fn::CustomActionFn,
    run_result::{RunResult, Status},
    script_runner::{MAX_ABANDONED, Outcome, ScriptRunner},
};
use crate::core::{http_message::HttpMessage, http_service::HttpService};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub trait ActionCompiler: Send + Sync {
    fn available(&self) -> bool;
    fn compile_action(&self, source: &str) -> Compiled<Arc<dyn CustomActionFn>>;
}

pub struct ScriptEngine {
    compiler: Arc<dyn ActionCompiler>,
    runner: ScriptRunner,
    gate: Mutex<()>,
    warmed: AtomicBool,
    library: Box<dyn Fn(&str) + Send + Sync>,
    checks: Box<dyn Fn() + Send + Sync>,
}
impl ScriptEngine {
    pub fn new(compiler: Arc<dyn ActionCompiler>) -> Self {
        Self::with_timeout(compiler, Duration::from_secs(10))
    }
    pub fn with_timeout(compiler: Arc<dyn ActionCompiler>, timeout: Duration) -> Self {
        Self {
            compiler,
            runner: ScriptRunner::new(timeout),
            gate: Mutex::new(()),
            warmed: AtomicBool::new(false),
            library: Box::new(|_| {}),
            checks: Box::new(|| {}),
        }
    }
    pub fn compiler(&self) -> &dyn ActionCompiler {
        self.compiler.as_ref()
    }
    pub fn abandoned_threads(&self) -> usize {
        self.runner.abandoned()
    }
    pub fn warm_up(&self) -> std::io::Result<()> {
        if !self.compiler.available() || self.warmed.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let compiler = Arc::clone(&self.compiler);
        if let Err(error) = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Cpu,
            "kibo-script-warmup",
            move || {
                let _ = compiler.compile_action("int a = 0;");
            })
        {
            self.warmed.store(false, Ordering::Relaxed);
            return Err(error);
        }
        Ok(())
    }
    pub fn set_library_opener(&mut self, open: impl Fn(&str) + Send + Sync + 'static) {
        self.library = Box::new(open);
    }
    pub fn open_in_library(&self, name: &str) {
        (self.library)(name);
    }
    pub fn set_scan_checks_opener(&mut self, open: impl Fn() + Send + Sync + 'static) {
        self.checks = Box::new(open);
    }
    pub fn open_scan_checks(&self) {
        (self.checks)();
    }

    pub fn run_custom_action(
        &self,
        source: &str,
        service: Option<&HttpService>,
        request: &HttpMessage,
        response: Option<&HttpMessage>,
        clipboard: impl Fn(&str) + Send + Sync + 'static,
        stop: &AtomicBool,
    ) -> RunResult {
        let _guard = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if self.runner.abandoned() >= MAX_ABANDONED {
            return RunResult::failed(
                Status::Failed,
                format!(
                    "{MAX_ABANDONED} scripts are still running and could not be stopped. Restart Kibo to stop them."
                ),
            );
        }
        if stop.load(Ordering::Relaxed) {
            return RunResult::failed(Status::Stopped, "stopped");
        }
        let action = match self.compiler.compile_action(source).result {
            Ok(action) => action,
            Err(errors) => return RunResult::failed(Status::Failed, errors.join("\n")),
        };
        let mut exchange = HttpRequestResponse::new(
            HttpRequest::of(service, Some(request)),
            response.map(|m| HttpResponse::of(Some(m))),
        );
        let utilities = Utilities::new(clipboard);
        let worker_output = utilities.clone();
        let ran = self.runner.call(
            move |cancel| {
                action.action(&mut exchange, &worker_output.with_cancellation(cancel))?;
                Ok(exchange.replacement().map(HttpRequest::message))
            },
            || stop.load(Ordering::Relaxed),
        );
        let still = if ran.abandoned {
            ". It is still running. Restart Kibo to stop it."
        } else {
            ""
        };
        let (status, error, new_request) = match (ran.outcome, ran.result) {
            (Outcome::Done, Some(Ok(replacement))) => (Status::Ok, None, replacement),
            (Outcome::Done, Some(Err(error))) => (Status::Failed, Some(error), None),
            (Outcome::Done, None) => (Status::Failed, Some("no result".into()), None),
            (Outcome::Timeout, _) => (
                Status::Timeout,
                Some(format!(
                    "stopped after {} s (time limit){still}",
                    self.runner.timeout_seconds()
                )),
                None,
            ),
            (Outcome::Stopped, _) => (Status::Stopped, Some(format!("stopped{still}")), None),
        };
        RunResult {
            status,
            log: utilities.log_lines(),
            log_cut: utilities.log_cut(),
            error,
            millis: ran.millis,
            new_request,
        }
    }
}
