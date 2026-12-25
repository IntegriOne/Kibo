#[cfg(test)]
mod tests;
use self::Action as A;
use super::*;
use iced::{Font, Size, futures::SinkExt, widget::column};
use kibo::core::{http_message::HttpMessage, http_service::HttpService};
use kibo::sequencer::sequencer_tool::{
    ANALYSES, AnalysisKind, AnalysisPhase, LiveCaptureConfig, LiveCaptureHandle,
    LiveCaptureSnapshot, MIN_SAMPLE, Report, SampleBatch, SequencerTool, TokenLocation,
    analyse_with_kind, form_fields, set_cookies,
};
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LocationKind {
    Cookie,
    FormField,
    #[default]
    Custom,
}

#[derive(Clone, Debug)]
pub(crate) struct LiveRequestItem {
    pub service: HttpService,
    pub request: HttpMessage,
    pub cookies: Vec<String>,
    pub form_fields: Vec<String>,
}

impl LiveRequestItem {
    fn select_defaults(&self) -> (LocationKind, Option<String>, Option<String>) {
        let cookie = self.cookies.first().cloned();
        let form = self.form_fields.first().cloned();
        let kind = LocationKind::Custom;
        (kind, cookie, form)
    }
}

pub(crate) struct LiveState {
    pub requests: Vec<LiveRequestItem>,
    pub selected: Option<usize>,
    pub location_kind: LocationKind,
    pub selected_cookie: Option<String>,
    pub selected_form: Option<String>,
    pub custom_start: String,
    pub custom_end: String,
    pub custom_summary: String,
    pub configuring_custom: bool,
    pub threads_input: String,
    pub throttle_input: String,
    pub max_samples_input: String,
    pub handle: Option<LiveCaptureHandle>,
    pub tokens: Vec<Arc<str>>,
    pub snapshot: LiveCaptureSnapshot,
    pub notice: String,
    pub capture_number: usize,
    pub analysis_window: Option<window::Id>,
    pub reported_tokens: usize,
}

impl Default for LiveState {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            selected: None,
            location_kind: LocationKind::Custom,
            selected_cookie: None,
            selected_form: None,
            custom_start: String::new(),
            custom_end: String::new(),
            custom_summary: String::new(),
            configuring_custom: false,
            threads_input: "5".to_owned(),
            throttle_input: "0".to_owned(),
            max_samples_input: "0".to_owned(),
            handle: None,
            tokens: Vec::new(),
            snapshot: LiveCaptureSnapshot::default(),
            notice: String::new(),
            capture_number: 0,
            analysis_window: None,
            reported_tokens: 0,
        }
    }
}

#[derive(Default)]
pub(crate) struct State {
    sample: SequencerTool,
    pub(crate) live: LiveState,
    deviation: Option<String>,
    notice: String,
    pending_import: Option<u64>,
    pub(crate) preview: bool,
    number: usize,
    pub windows: HashMap<window::Id, Analysis>,
}
#[derive(Debug, Clone)]
pub enum Action {
    Paste,
    Load,
    Clear,
    Analyze,
    Ignore(bool),
    Deviation(String),
    PadStart(bool),
    Pad(String),
    Decode(bool),
    Enable(usize, bool),
    Defaults,
    Finished(Completion),
    Cancel(window::Id),
    Redo(window::Id),
    Tab(window::Id, usize),
    Select(window::Id, text_editor::Action),
    Copy(window::Id),
    CopyTokens(window::Id),
    SaveTokens(window::Id),
    ExportReport(window::Id),
    SelectLiveRequest(usize),
    RemoveLiveRequest,
    ClearLiveRequests,
    LocationKind(LocationKind),
    PickCookie(String),
    PickForm(String),
    CustomStart(String),
    CustomEnd(String),
    ConfigureCustom,
    CloseCustom(bool),
    LiveThreads(String),
    LiveThrottle(String),
    LiveMaxSamples(String),
    StartLive,
    PauseLive(bool),
    StopLive,
    AnalyzeLive,
    LiveTick,
}
#[derive(Debug, Clone)]
pub enum Completion {
    Import(u64, Result<Option<Arc<SampleBatch>>, String>),
    Phase(window::Id, u64, AnalysisPhase),
    Analysis(window::Id, u64, Result<Arc<Report>, String>),
    Export(window::Id, Result<Option<String>, String>),
}

enum AnalysisStatus {
    Running,
    Cancelling,
    Cancelled,
    Failed(String),
    Ready(Arc<Report>),
}

pub(crate) struct Analysis {
    pub title: String,
    raw: Vec<Arc<str>>,
    revision: u64,
    stop: Arc<AtomicBool>,
    status: AnalysisStatus,
    phase: AnalysisPhase,
    tab: usize,
    content: [text_editor::Content; 3],
    export_notice: Option<String>,
}
impl Drop for Analysis {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn send(action: Action) -> M {
    M::Sequence(action)
}
impl Analysis {
    fn show(&mut self, index: usize) {
        if index >= self.content.len() {
            return;
        }
        self.tab = index;
        let AnalysisStatus::Ready(report) = &self.status else {
            return;
        };
        let text = match index {
            0 => &report.summary,
            1 => &report.characters,
            2 => &report.bits,
            _ => return,
        };
        if self.content[index].is_empty() {
            self.content[index] = text_editor::Content::with_text(text);
        }
    }
    pub(crate) fn view(&self, id: window::Id) -> View<'_> {
        let mut tabs = row![].align_y(Center);
        for (index, name) in ["summary", "character-level analysis", "bit-level analysis"]
            .into_iter()
            .enumerate()
        {
            tabs = tabs.push(tab(name, send(A::Tab(id, index)), index == self.tab));
        }
        if !matches!(self.status, AnalysisStatus::Ready(_)) && self.content[self.tab].is_empty() {
            let message = match &self.status {
                AnalysisStatus::Running => "collecting tokens...",
                AnalysisStatus::Cancelling => "collecting tokens...",
                AnalysisStatus::Cancelled => "analysis cancelled",
                AnalysisStatus::Failed(error) => error.as_str(),
                AnalysisStatus::Ready(_) => "",
            };
            return container(column![tabs, label(message).font(Font::MONOSPACE)].spacing(8))
                .padding(12)
                .into();
        }
        let editor = shortcuts::editor(&self.content[self.tab], move |action| {
            send(A::Select(id, action))
        })
        .font(Font::MONOSPACE)
        .size(13)
        .height(Fill);
        // The result window toolbar: cancel a running analysis, rerun it, and
        // take the report or the raw tokens out.
        let mut bar = row![].spacing(6);
        if matches!(self.status, AnalysisStatus::Running) {
            bar = bar.push(btn("Cancel", send(A::Cancel(id))));
        }
        if matches!(self.status, AnalysisStatus::Ready(_)) {
            bar = bar.push(btn("Redo", send(A::Redo(id))));
            bar = bar.push(btn("Copy", send(A::Copy(id))));
            bar = bar.push(btn("Copy tokens", send(A::CopyTokens(id))));
            bar = bar.push(btn("Save tokens", send(A::SaveTokens(id))));
            bar = bar.push(btn("Export report", send(A::ExportReport(id))));
        }
        let mut body = column![tabs, bar, editor].spacing(8);
        if let Some(notice) = &self.export_notice {
            body = body.push(label(notice));
        }
        container(body).padding(12).into()
    }
}
impl App {
    pub(crate) fn live_capture_subscription(&self) -> iced::Subscription<M> {
        if self.tools.sequence.live.handle.is_none() {
            return iced::Subscription::none();
        }
        iced::time::every(std::time::Duration::from_millis(100)).map(|_| send(A::LiveTick))
    }

    pub(crate) fn receive_sequencer_request(
        &mut self,
        service: HttpService,
        request: HttpMessage,
        response: Option<HttpMessage>,
    ) {
        let live = &mut self.tools.sequence.live;
        let cookies = response.as_ref().map(set_cookies).unwrap_or_default();
        let form_fields = response
            .as_ref()
            .map(|r| form_fields(&r.body_text()))
            .unwrap_or_default();
        let item = LiveRequestItem {
            service,
            request,
            cookies,
            form_fields,
        };
        let (kind, cookie, form) = item.select_defaults();
        live.requests.push(item);
        live.selected = Some(live.requests.len() - 1);
        live.location_kind = kind;
        live.selected_cookie = cookie;
        live.selected_form = form;
        live.notice.clear();
        self.go(Tab::Sequencer, 0);
    }

    fn sync_live_selection(&mut self, index: Option<usize>) {
        let live = &mut self.tools.sequence.live;
        live.selected = index.filter(|&i| i < live.requests.len());
        if let Some(item) = live.selected.and_then(|i| live.requests.get(i)) {
            let (kind, cookie, form) = item.select_defaults();
            live.location_kind = kind;
            live.selected_cookie = cookie;
            live.selected_form = form;
        } else {
            live.location_kind = LocationKind::Custom;
            live.selected_cookie = None;
            live.selected_form = None;
        }
    }

    fn spawn_analysis_task(
        id: window::Id,
        revision: u64,
        raw: Vec<Arc<str>>,
        options: kibo::sequencer::sequencer_tool::Options,
        kind: AnalysisKind,
        stop: Arc<AtomicBool>,
    ) -> Task<M> {
        Task::stream(iced::stream::channel(3, async move |mut output| {
            let mut progress = output.clone();
            let result = kibo::core::resource_pool::spawn_blocking_managed(
                kibo::core::resource_pool::ThreadClass::Cpu,
                "ui-sequencer-analyse",
                move || {
                analyse_with_kind(&raw, &options, &stop, kind, |phase| {
                    let _ = progress
                        .try_send(send(A::Finished(Completion::Phase(id, revision, phase))));
                })
                .map(Arc::new)
            })
            .await
            .unwrap_or_else(|_| Err("Analysis could not finish.".into()));
            let _ = output
                .send(send(A::Finished(Completion::Analysis(
                    id, revision, result,
                ))))
                .await;
        }))
    }

    fn open_analysis_window(
        &mut self,
        title: String,
        raw: Vec<Arc<str>>,
        options: kibo::sequencer::sequencer_tool::Options,
        kind: AnalysisKind,
    ) -> Task<M> {
        let stop = Arc::new(AtomicBool::new(false));
        let (id, open) = window::open(window::Settings {
            size: Size::new(1000., 600.),
            min_size: Some(Size::new(600., 300.)),
            position: window::Position::Centered,
            icon: crate::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        let revision = 1;
        self.tools.sequence.windows.insert(
            id,
            Analysis {
                title,
                raw: raw.clone(),
                revision,
                stop: stop.clone(),
                tab: 0,
                status: AnalysisStatus::Running,
                phase: AnalysisPhase::Preparing,
                content: Default::default(),
                export_notice: None,
            },
        );
        let work = Self::spawn_analysis_task(id, revision, raw, options, kind, stop);
        open.map(|_| M::Ignore).chain(work)
    }

    fn open_live_analysis_window(&mut self, title: String) -> Task<M> {
        let (id, open) = window::open(window::Settings {
            size: Size::new(1000., 600.),
            min_size: Some(Size::new(600., 300.)),
            position: window::Position::Centered,
            icon: crate::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.tools.sequence.live.analysis_window = Some(id);
        self.tools.sequence.live.reported_tokens = 0;
        self.tools.sequence.windows.insert(
            id,
            Analysis {
                title,
                raw: Vec::new(),
                revision: 0,
                stop: Arc::new(AtomicBool::new(false)),
                status: AnalysisStatus::Running,
                phase: AnalysisPhase::Preparing,
                tab: 0,
                content: Default::default(),
                export_notice: None,
            },
        );
        open.map(|_| M::Ignore)
    }

    fn refresh_live_analysis(&mut self, force: bool) -> Task<M> {
        let s = &mut self.tools.sequence;
        let count = s.live.tokens.len();
        let should_update = force || count < 20 || count / 20 > s.live.reported_tokens / 20;
        if !should_update || count == s.live.reported_tokens {
            return Task::none();
        }
        let Some(id) = s.live.analysis_window else {
            return Task::none();
        };
        let Some(win) = s.windows.get_mut(&id) else {
            return Task::none();
        };
        s.live.reported_tokens = count;
        win.stop.store(true, Ordering::Relaxed);
        win.revision = win.revision.saturating_add(1);
        let revision = win.revision;
        let stop = Arc::new(AtomicBool::new(false));
        win.stop = stop.clone();
        win.raw = s.live.tokens.clone();
        win.status = AnalysisStatus::Running;
        win.phase = AnalysisPhase::Preparing;
        Self::spawn_analysis_task(
            id,
            revision,
            win.raw.clone(),
            s.sample.options.clone(),
            AnalysisKind::Live,
            stop,
        )
    }

    fn format_full_report(title: &str, report: &Report) -> String {
        format!(
            "{title}\n\n=== Summary ===\n{}\n\n=== Character-level analysis ===\n{}\n\n=== Bit-level analysis ===\n{}\n",
            report.summary, report.characters, report.bits
        )
    }

    fn export_analysis_text_with(
        &mut self,
        id: window::Id,
        text: String,
        pick: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        if let Some(win) = self.tools.sequence.windows.get_mut(&id) {
            win.export_notice = None;
        }
        Task::perform(
            async move {
                let Some(path) = pick.await else {
                    return Ok(None);
                };
                let display = path.display().to_string();
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-sequencer-export",
                    move || std::fs::write(&path, text),
                )
                    .await
                    .map_err(|_| "Export task failed.".to_owned())?
                    .map_err(|err| format!("Could not save {display}: {err}"))?;
                Ok(Some(format!("Saved to {display}")))
            },
            move |result| send(A::Finished(Completion::Export(id, result))),
        )
    }

    fn begin_sample_import(&mut self) -> Option<u64> {
        static NEXT_IMPORT: AtomicU64 = AtomicU64::new(0);
        let s = &mut self.tools.sequence;
        if s.pending_import.is_some() {
            return None;
        }
        let id = NEXT_IMPORT.fetch_add(1, Ordering::Relaxed);
        s.notice.clear();
        s.pending_import = Some(id);
        Some(id)
    }

    fn import_samples(
        &mut self,
        select: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        let Some(id) = self.begin_sample_import() else {
            return Task::none();
        };
        Task::perform(
            async move {
                let Some(path) = select.await else {
                    return Ok(None);
                };
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-sequencer-import",
                    move || {
                    let data = kibo::read_local(&path).map_err(|err| err.to_string())?;
                    let text = std::str::from_utf8(&data).map_err(|err| err.to_string())?;
                    SampleBatch::parse(text).map(Arc::new).map(Some)
                })
                .await
                .unwrap_or_else(|_| Err("Sample file could not be read.".into()))
            },
            move |result| send(A::Finished(Completion::Import(id, result))),
        )
    }

    fn samples_added(&mut self, result: Result<usize, String>) {
        let s = &mut self.tools.sequence;
        match result {
            Err(err) => s.notice = err,
            Ok(0) => s.notice = "No non-empty lines found.".into(),
            Ok(_) => {
                s.notice.clear();
                self.refresh_sample_editor();
            }
        }
    }
    fn refresh_sample_editor(&mut self) {
        let s = &mut self.tools.sequence;
        let tokens = s.sample.tokens();
        // Bound editor layout for large imports. Reports still use every original token.
        let mut display = String::new();
        s.preview = false;
        for (index, line) in tokens.iter().enumerate() {
            let separator = if index == 0 {
                ""
            } else if display.ends_with('\r') {
                // Keep the sample's CR separate from the editor's line ending.
                "\r\n"
            } else {
                "\n"
            };
            if index >= 10_000 || display.len() + separator.len() + line.len() > 1024 * 1024 {
                s.preview = true;
                break;
            }
            display.push_str(separator);
            display.push_str(line);
        }
        self.editors[1] = text_editor::Content::with_text(&display);
    }
    pub(crate) fn edited_samples(&mut self) {
        let s = &mut self.tools.sequence;
        let mut next = SequencerTool::default();
        let text = self.editors[1].text();
        match SampleBatch::parse_clipboard(&text).and_then(|batch| next.append_batch(batch)) {
            Ok(_) => {
                next.options = std::mem::take(&mut s.sample.options);
                s.sample = next;
                s.notice.clear();
                if text.len() > 1024 * 1024 || self.editors[1].line_count() > 10_000 {
                    self.refresh_sample_editor();
                }
            }
            Err(err) => {
                self.refresh_sample_editor();
                self.tools.sequence.notice = err;
            }
        }
    }
    pub(crate) fn sequence_action(&mut self, action: Action) -> Task<M> {
        let s = &mut self.tools.sequence;
        let options = &mut s.sample.options;
        match action {
            A::Load => {
                return self.import_samples(async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Load samples")
                        .pick_file()
                        .await
                        .map(|file| file.path().to_owned())
                });
            }
            A::Paste => {
                if let Some(id) = self.begin_sample_import() {
                    return iced::clipboard::read().then(move |text| {
                        Task::perform(
                            async move {
                                let text = text.ok_or("No clipboard text available.")?;
                                kibo::core::resource_pool::spawn_blocking_managed(
                                    kibo::core::resource_pool::ThreadClass::Cpu,
                                    "ui-sequencer-parse-clipboard",
                                    move || {
                                    SampleBatch::parse_clipboard(&text)
                                },
                                )
                                .await
                                .map_err(|_| "Clipboard samples could not be parsed.")?
                                .map(Arc::new)
                                .map(Some)
                            },
                            move |result| send(A::Finished(Completion::Import(id, result))),
                        )
                    });
                }
            }
            A::Finished(Completion::Import(id, result)) => {
                if s.pending_import == Some(id) {
                    s.pending_import = None;
                    match result {
                        Ok(Some(batch)) => {
                            let result = s.sample.append_batch(Arc::unwrap_or_clone(batch));
                            self.samples_added(result);
                        }
                        Ok(None) => {}
                        Err(error) => s.notice = error,
                    }
                }
            }
            A::Clear => {
                s.pending_import = None;
                s.sample.clear();
                s.notice.clear();
                s.preview = false;
                self.editors[1] = text_editor::Content::new();
            }
            A::Ignore(on) => options.ignore_outliers = on,
            A::Deviation(value) => {
                options.deviation = value.trim().parse().unwrap_or(5);
                s.deviation = Some(value);
            }
            A::PadStart(on) => options.pad_start = on,
            A::Pad(value) => options.pad = value,
            A::Decode(on) => options.decode = on,
            A::Enable(index, on) => {
                if let Some(enabled) = options.enabled.get_mut(index) {
                    *enabled = on;
                }
            }
            A::Defaults => {
                *options = Default::default();
                s.deviation = None;
            }
            A::Analyze => {
                if s.pending_import.is_some() {
                    return Task::none();
                }
                if s.sample.tokens().len() < MIN_SAMPLE {
                    s.notice = format!("At least {MIN_SAMPLE} tokens must be loaded.");
                    return Task::none();
                }
                s.notice.clear();
                if let Some((&id, _)) = s.windows.iter().find(|(_, w)| {
                    matches!(
                        w.status,
                        AnalysisStatus::Running | AnalysisStatus::Cancelling
                    )
                }) {
                    return window::gain_focus(id);
                }
                let raw = s.sample.tokens().to_vec();
                let options = s.sample.options.clone();
                s.number += 1;
                let title = format!("sequencer [manual load analysis #{}]", s.number);
                return self.open_analysis_window(title, raw, options, AnalysisKind::Manual);
            }
            A::Redo(id) => {
                let options = s.sample.options.clone();
                if let Some(win) = s.windows.get_mut(&id) {
                    win.stop.store(true, Ordering::Relaxed);
                    win.revision = win.revision.saturating_add(1);
                    let revision = win.revision;
                    let stop = Arc::new(AtomicBool::new(false));
                    win.stop = stop.clone();
                    win.status = AnalysisStatus::Running;
                    win.phase = AnalysisPhase::Preparing;
                    win.content = Default::default();
                    win.export_notice = None;
                    let raw = win.raw.clone();
                    return Self::spawn_analysis_task(
                        id,
                        revision,
                        raw,
                        options,
                        AnalysisKind::Manual,
                        stop,
                    );
                }
            }
            A::Cancel(id) => {
                if let Some(win) = s.windows.get_mut(&id)
                    && matches!(win.status, AnalysisStatus::Running)
                {
                    win.stop.store(true, Ordering::Relaxed);
                    win.status = AnalysisStatus::Cancelling;
                }
            }
            A::Finished(Completion::Phase(id, revision, phase)) => {
                if let Some(win) = s.windows.get_mut(&id)
                    && win.revision == revision
                    && matches!(win.status, AnalysisStatus::Running)
                {
                    win.phase = phase;
                }
            }
            A::Finished(Completion::Analysis(id, revision, out)) => {
                if let Some(win) = s.windows.get_mut(&id)
                    && win.revision == revision
                {
                    match win.status {
                        AnalysisStatus::Cancelling => win.status = AnalysisStatus::Cancelled,
                        AnalysisStatus::Running => {
                            win.status = match out {
                                Ok(report) => AnalysisStatus::Ready(report),
                                Err(error) => AnalysisStatus::Failed(error),
                            };
                            if let AnalysisStatus::Ready(report) = &win.status {
                                win.content = [
                                    text_editor::Content::with_text(&report.summary),
                                    text_editor::Content::with_text(&report.characters),
                                    text_editor::Content::with_text(&report.bits),
                                ];
                            }
                            win.show(win.tab);
                        }
                        _ => {}
                    }
                }
            }
            A::Tab(id, index) => {
                if let Some(win) = s.windows.get_mut(&id) {
                    win.show(index);
                }
            }
            A::Select(id, a) => {
                if !a.is_edit()
                    && let Some(win) = s.windows.get_mut(&id)
                    && matches!(win.status, AnalysisStatus::Ready(_))
                {
                    win.content[win.tab].perform(a);
                }
            }
            A::Copy(id) => {
                if let Some(win) = s.windows.get(&id)
                    && matches!(win.status, AnalysisStatus::Ready(_))
                {
                    return iced::clipboard::write(win.content[win.tab].text());
                }
            }
            A::CopyTokens(id) => {
                if let Some(win) = s.windows.get(&id)
                    && matches!(win.status, AnalysisStatus::Ready(_))
                {
                    let joined = win
                        .raw
                        .iter()
                        .map(|token| token.as_ref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    return iced::clipboard::write(joined);
                }
            }
            A::SaveTokens(id) => {
                if let Some(win) = s.windows.get(&id)
                    && matches!(win.status, AnalysisStatus::Ready(_))
                {
                    let joined = win
                        .raw
                        .iter()
                        .map(|token| token.as_ref())
                        .collect::<Vec<_>>()
                        .join("\n");
                    return self.export_analysis_text_with(id, joined, async {
                        crate::outputs::SEQUENCER
                            .async_dialog()
                            .set_title("Save tokens")
                            .set_file_name("sequencer-tokens.txt")
                            .save_file()
                            .await
                            .map(|file| file.path().to_owned())
                    });
                }
            }
            A::ExportReport(id) => {
                if let Some(win) = s.windows.get(&id)
                    && let AnalysisStatus::Ready(report) = &win.status
                {
                    let body = Self::format_full_report(&win.title, report);
                    return self.export_analysis_text_with(id, body, async {
                        crate::outputs::SEQUENCER
                            .async_dialog()
                            .set_title("Export Sequencer report")
                            .set_file_name("sequencer-report.txt")
                            .save_file()
                            .await
                            .map(|file| file.path().to_owned())
                    });
                }
            }
            A::Finished(Completion::Export(id, result)) => {
                if let Some(win) = s.windows.get_mut(&id) {
                    win.export_notice = match result {
                        Ok(Some(msg)) => Some(msg),
                        Ok(None) => None,
                        Err(err) => Some(err),
                    };
                }
            }
            A::SelectLiveRequest(idx) => {
                self.sync_live_selection(Some(idx));
            }
            A::RemoveLiveRequest => {
                if let Some(idx) = s.live.selected
                    && idx < s.live.requests.len()
                {
                    s.live.requests.remove(idx);
                    let next = if s.live.requests.is_empty() {
                        None
                    } else {
                        Some(idx.min(s.live.requests.len() - 1))
                    };
                    self.sync_live_selection(next);
                }
            }
            A::ClearLiveRequests => {
                s.live.requests.clear();
                self.sync_live_selection(None);
            }
            A::LocationKind(kind) => s.live.location_kind = kind,
            A::PickCookie(cookie) => {
                s.live.selected_cookie = Some(cookie);
                s.live.location_kind = LocationKind::Cookie;
            }
            A::PickForm(field) => {
                s.live.selected_form = Some(field);
                s.live.location_kind = LocationKind::FormField;
            }
            A::CustomStart(val) => {
                s.live.custom_start = val;
                s.live.location_kind = LocationKind::Custom;
            }
            A::CustomEnd(val) => {
                s.live.custom_end = val;
                s.live.location_kind = LocationKind::Custom;
            }
            A::ConfigureCustom => s.live.configuring_custom = true,
            A::CloseCustom(accepted) => {
                s.live.configuring_custom = false;
                if accepted {
                    s.live.custom_summary =
                        if s.live.custom_start.is_empty() && s.live.custom_end.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "after \"{}\" until \"{}\"",
                                s.live.custom_start, s.live.custom_end
                            )
                        };
                }
            }
            A::LiveThreads(val) => s.live.threads_input = val,
            A::LiveThrottle(val) => s.live.throttle_input = val,
            A::LiveMaxSamples(val) => s.live.max_samples_input = val,
            A::StartLive => {
                if s.live
                    .handle
                    .as_ref()
                    .is_some_and(LiveCaptureHandle::is_running)
                {
                    return Task::none();
                }
                let Some(item) = s
                    .live
                    .selected
                    .and_then(|i| s.live.requests.get(i))
                    .cloned()
                else {
                    s.live.notice = "Select or send a request for live capture first.".into();
                    return Task::none();
                };
                let location = match s.live.location_kind {
                    LocationKind::Cookie => {
                        let name = s
                            .live
                            .selected_cookie
                            .as_deref()
                            .and_then(|nv| nv.split_once('='))
                            .map(|(n, _)| n.trim().to_owned())
                            .unwrap_or_default();
                        if name.is_empty() {
                            s.live.notice = "Choose a Set-Cookie token source.".into();
                            return Task::none();
                        }
                        TokenLocation::Cookie(name)
                    }
                    LocationKind::FormField => {
                        let name = s
                            .live
                            .selected_form
                            .as_deref()
                            .and_then(|nv| nv.split_once('='))
                            .map(|(n, _)| n.trim().to_owned())
                            .unwrap_or_default();
                        if name.is_empty() {
                            s.live.notice = "Choose a form field token source.".into();
                            return Task::none();
                        }
                        TokenLocation::FormField(name)
                    }
                    LocationKind::Custom => {
                        if s.live.custom_start.is_empty() && s.live.custom_end.is_empty() {
                            s.live.notice =
                                "Specify a start or end delimiter for custom token location."
                                    .into();
                            return Task::none();
                        }
                        TokenLocation::Custom {
                            start: s.live.custom_start.clone(),
                            end: s.live.custom_end.clone(),
                        }
                    }
                };
                let config = LiveCaptureConfig {
                    threads: s.live.threads_input.trim().parse().unwrap_or(5),
                    throttle_ms: s.live.throttle_input.trim().parse().unwrap_or(0),
                    max_samples: s.live.max_samples_input.trim().parse().unwrap_or(0),
                };
                let host = item.service.host().to_owned();
                // The capture shares the suite session hook and the traffic
                // log, as the original loop does through `ctx.sessions()`.
                let suite = kibo::sequencer::sequencer_tool::CaptureContext {
                    session: self.sessions.as_ref().map(|manager| {
                        std::sync::Arc::clone(manager)
                            as std::sync::Arc<dyn kibo::core::session_hook::SessionHook>
                    }),
                    traffic: self
                        .suite
                        .as_ref()
                        .map(|context| context.traffic_log.clone()),
                };
                match LiveCaptureHandle::start(item.service, item.request, location, config, suite)
                {
                    Ok(handle) => {
                        s.live.tokens.clear();
                        s.live.snapshot = handle.snapshot();
                        s.live.handle = Some(handle);
                        s.live.notice.clear();
                        s.live.capture_number += 1;
                        let title = format!(
                            "sequencer [live capture #{}: {host}]",
                            s.live.capture_number
                        );
                        return self.open_live_analysis_window(title);
                    }
                    Err(err) => s.live.notice = err,
                }
            }
            A::PauseLive(paused) => {
                if let Some(handle) = &s.live.handle {
                    handle.set_paused(paused);
                    s.live.snapshot = handle.snapshot();
                }
            }
            A::StopLive => {
                if let Some(handle) = s.live.handle.take() {
                    handle.stop();
                    let mut snap = handle.snapshot();
                    if snap.tokens > s.live.tokens.len() {
                        s.live
                            .tokens
                            .extend(handle.tokens_since(s.live.tokens.len()));
                    }
                    snap.running = false;
                    s.live.snapshot = snap;
                    // Reap worker threads off the UI thread so slow sockets never freeze the GUI.
                    if kibo::core::resource_pool::spawn_managed(
                        kibo::core::resource_pool::ThreadClass::Io,
                        "ui-sequencer-reap",
                        move || drop(handle),
                    )
                    .is_err()
                    {
                        // Thread pool unavailable; drop handled by fallback if spawn fails.
                    }
                }
                return self.refresh_live_analysis(true);
            }
            A::LiveTick => {
                if let Some(handle) = &s.live.handle {
                    let snap = handle.snapshot();
                    if snap.tokens > s.live.tokens.len() {
                        s.live
                            .tokens
                            .extend(handle.tokens_since(s.live.tokens.len()));
                    }
                    s.live.snapshot = snap;
                    if !s.live.snapshot.running
                        && let Some(done) = s.live.handle.take()
                    {
                        let _ = kibo::core::resource_pool::spawn_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-sequencer-reap",
                            move || drop(done),
                        );
                    }
                }
                let finished = !s.live.snapshot.running;
                return self.refresh_live_analysis(finished);
            }
            A::AnalyzeLive => {
                if let Some(handle) = &s.live.handle {
                    let snap = handle.snapshot();
                    if snap.tokens > s.live.tokens.len() {
                        s.live
                            .tokens
                            .extend(handle.tokens_since(s.live.tokens.len()));
                    }
                }
                if s.live.tokens.len() < MIN_SAMPLE {
                    s.live.notice = format!(
                        "At least {MIN_SAMPLE} live tokens must be captured before analyzing."
                    );
                    return Task::none();
                }
                s.live.notice.clear();
                let raw = s.live.tokens.clone();
                let options = s.sample.options.clone();
                let title = format!("sequencer [live capture #{}]", s.live.capture_number.max(1));
                return self.open_analysis_window(title, raw, options, AnalysisKind::Live);
            }
        }
        Task::none()
    }
    pub(crate) fn sequencer(&self) -> View<'_> {
        if self.page() == 0 {
            return self.sequencer_live();
        }
        if self.page() != 1 {
            return column![
                title("Sequencer settings"),
                label("The randomness tests applied to captured tokens are configured under Settings > Sequencer."),
                primary("Sequencer settings", settings::Page::Sequencer.open())
            ]
            .spacing(12)
            .into();
        }
        let s = &self.tools.sequence;
        let enabled = |action| s.pending_import.is_none().then(|| send(action));
        let lengths = s.sample.lengths();
        let counter = |name: &'static str, n: Option<usize>| {
            row![
                label(name),
                bold(n.map(|i| i.to_string()).unwrap_or_default())
            ]
            .spacing(6)
        };
        let mut page = column![
            title("Manual load"),
            label(
                "Load a sample of tokens you already have, and run the statistical analysis on it."
            ),
            primary("Analyze now", send(A::Analyze)).on_press_maybe(enabled(A::Analyze)),
            column![
                counter("Tokens loaded:", Some(s.sample.tokens().len())),
                counter("Shortest:", lengths.map(|p| p.0)),
                counter("Longest:", lengths.map(|p| p.1))
            ]
            .spacing(5)
        ]
        .spacing(11);
        if s.pending_import.is_some() {
            page = page.push(label("Loading local samples…"));
        } else if !s.notice.is_empty() {
            page = page.push(label(&s.notice));
        }
        if s.preview {
            page = page.push(label(
                "Read-only preview of the first rows. Analysis includes the full sample.",
            ));
        }
        let buttons = column![
            btn("Paste", send(A::Paste))
                .on_press_maybe(enabled(A::Paste))
                .width(91),
            btn("Load ...", send(A::Load))
                .on_press_maybe(enabled(A::Load))
                .width(91),
            btn("Clear", send(A::Clear)).width(91)
        ]
        .spacing(5);
        page.push(
            row![
                buttons,
                container(shortcuts::editor(&self.editors[1], |_| M::Ignore).font(Font::MONOSPACE))
                    .width(320)
                    .height(Fill)
            ]
            .spacing(6),
        )
        .into()
    }

    fn sequencer_live(&self) -> View<'_> {
        let live = &self.tools.sequence.live;
        let running = live
            .handle
            .as_ref()
            .is_some_and(LiveCaptureHandle::is_running);
        let has_selection = live.selected.and_then(|i| live.requests.get(i)).is_some();

        let mut req_list = column![].spacing(3);
        if live.requests.is_empty() {
            req_list = req_list.push(
                label("No live capture requests yet. Use Send to Sequencer from Proxy, Target, or Repeater.")
                    .size(13),
            );
        } else {
            for (idx, item) in live.requests.iter().enumerate() {
                let selected = live.selected == Some(idx);
                let line = format!(
                    "#{}  {}  {}",
                    idx + 1,
                    item.service.url(),
                    item.request.start_line()
                );
                let row_btn = control(
                    label(line).wrapping(text::Wrapping::None),
                    send(A::SelectLiveRequest(idx)),
                    if selected { SELECTED } else { CLEAR },
                )
                .width(Fill);
                req_list = req_list.push(row_btn);
            }
        }

        let req_actions = column![
            btn("Remove", send(A::RemoveLiveRequest))
                .on_press_maybe((!running && has_selection).then(|| send(A::RemoveLiveRequest)))
                .width(91),
            btn("Clear", send(A::ClearLiveRequests))
                .on_press_maybe(
                    (!running && !live.requests.is_empty()).then(|| send(A::ClearLiveRequests))
                )
                .width(91),
        ]
        .spacing(5);

        let selected_item = live.selected.and_then(|i| live.requests.get(i));
        let cookies = selected_item.map(|i| i.cookies.as_slice()).unwrap_or(&[]);
        let forms = selected_item
            .map(|i| i.form_fields.as_slice())
            .unwrap_or(&[]);

        let cookie_picker = pick_list(cookies, live.selected_cookie.as_ref(), |c| {
            send(A::PickCookie(c))
        })
        .placeholder(if cookies.is_empty() {
            "No Set-Cookie headers"
        } else {
            "Select cookie"
        })
        .width(280);

        let form_picker = pick_list(forms, live.selected_form.as_ref(), |f| send(A::PickForm(f)))
            .placeholder(if forms.is_empty() {
                "No HTML form fields"
            } else {
                "Select form field"
            })
            .width(280);

        let token_location = column![
            title("Token location within response"),
            label("Mark where in the response the token appears."),
            row![
                radio(
                    "Cookie:",
                    LocationKind::Cookie,
                    (!cookies.is_empty()).then_some(live.location_kind),
                    |k| send(A::LocationKind(k)),
                )
                .width(140),
                cookie_picker,
            ]
            .spacing(10)
            .align_y(Center),
            row![
                radio(
                    "Form field:",
                    LocationKind::FormField,
                    (!forms.is_empty()).then_some(live.location_kind),
                    |k| send(A::LocationKind(k)),
                )
                .width(140),
                form_picker,
            ]
            .spacing(10)
            .align_y(Center),
            row![
                radio(
                    "Custom location:",
                    LocationKind::Custom,
                    has_selection.then_some(live.location_kind),
                    |k| send(A::LocationKind(k)),
                )
                .width(140),
                paper(label(&live.custom_summary), WHITE)
                    .padding(6)
                    .width(280),
                btn("Configure", send(A::ConfigureCustom)),
            ]
            .spacing(10)
            .align_y(Center),
        ]
        .spacing(10);

        let status_text = format!(
            "live capture ({} tokens)   requests: {}   errors: {}",
            live.tokens.len(),
            live.snapshot.requests,
            live.snapshot.errors
        );

        let mut capture_controls = row![].spacing(10).align_y(Center);
        if running {
            capture_controls =
                capture_controls.push(primary("Stop live capture", send(A::StopLive)));
            capture_controls = capture_controls.push(
                checkbox(live.snapshot.paused)
                    .label("Paused")
                    .on_toggle(|v| send(A::PauseLive(v))),
            );
        } else {
            capture_controls = capture_controls.push(
                primary("Start live capture", send(A::StartLive))
                    .on_press_maybe(has_selection.then(|| send(A::StartLive))),
            );
        }
        capture_controls = capture_controls.push(btn("Analyze now", send(A::AnalyzeLive)));
        let mut page = column![
            title("Select live capture request"),
            label(
                "Requests sent here from other tools can be used for a live capture. Pick the request, set the options below, then click \"Start live capture\"."
            ),
            row![
                req_actions,
                paper(scrollable(req_list).height(120), WHITE)
                    .padding(8)
                    .width(Fill)
            ]
            .spacing(10),
            capture_controls,
            label(status_text),
        ]
        .spacing(11);

        if !live.notice.is_empty() {
            page = page.push(label(&live.notice));
        } else if let Some(err) = &live.snapshot.last_error {
            page = page.push(label(format!("Last HTTP error: {err}")).size(12));
        }

        let base: View<'_> = page.push(hline()).push(token_location).into();
        if !live.configuring_custom {
            return base;
        }
        let form = column![
            title("Custom token location"),
            row![
                label("Starts after:"),
                field("", &live.custom_start, |v| send(A::CustomStart(v))).width(280)
            ]
            .spacing(10)
            .align_y(Center),
            row![
                label("Ends at:"),
                field("", &live.custom_end, |v| send(A::CustomEnd(v))).width(280)
            ]
            .spacing(10)
            .align_y(Center),
            row![
                space().width(Fill),
                btn("Cancel", send(A::CloseCustom(false))),
                primary("OK", send(A::CloseCustom(true)))
            ]
            .spacing(8),
        ]
        .spacing(12);
        let panel = paper(paper(form, WHITE).padding(16).width(480), LINE).padding(1);
        stack![base, container(opaque(panel)).center(Fill)].into()
    }

    pub(crate) fn sequence_settings(&self) -> View<'_> {
        let s = &self.tools.sequence;
        let opt = &s.sample.options;
        let live = &s.live;
        let check = |caption: &'static str, on: bool, f: fn(bool) -> A| {
            checkbox(on)
                .label(caption)
                .size(16)
                .text_size(13.5)
                .on_toggle(move |b| send(f(b)))
        };
        let test = |i: usize| {
            checkbox(opt.enabled[i])
                .label(ANALYSES[i])
                .size(16)
                .text_size(13.5)
                .on_toggle(move |b| send(A::Enable(i, b)))
        };
        let ignore_length = row![
            check(
                "Ignore tokens whose length deviates by",
                opt.ignore_outliers,
                A::Ignore
            ),
            field("5", s.deviation.as_deref().unwrap_or("5"), |v| send(
                A::Deviation(v)
            ))
            .width(54),
            label("characters")
        ]
        .spacing(7)
        .align_y(Center);
        let handling = column![
            title("Token handling"),
            label("How tokens are prepared before they are analysed."),
            row![
                label("Pad short tokens at:"),
                radio("Start", true, Some(opt.pad_start), |b| send(A::PadStart(b)))
                    .size(15)
                    .text_size(14),
                radio("End", false, Some(opt.pad_start), |b| send(A::PadStart(b)))
                    .size(15)
                    .text_size(14)
            ]
            .align_y(Center)
            .spacing(10),
            row![
                label("Pad with (single character or 2-digit ASCII hex code):"),
                field("0", &opt.pad, |v| send(A::Pad(v))).width(54)
            ]
            .spacing(7)
            .align_y(Center),
            check("Base64-decode before analyzing", opt.decode, A::Decode)
        ]
        .spacing(10);
        let analysis = column![
            title("Token analysis"),
            label("Which kinds of analysis Sequencer carries out."),
            test(0),
            test(1),
            label("The options below choose the analyses carried out at the bit level."),
            row![
                column![test(2), test(3), test(4), test(5)].spacing(8),
                column![test(6), test(7), test(8), test(9)].spacing(8)
            ]
            .spacing(50),
            btn("Restore defaults", send(A::Defaults)),
        ]
        .spacing(12);
        let live_capture_settings = column![
            title("Live capture"),
            label("How the live capture sends its requests and collects tokens."),
            row![
                label("Number of threads:"),
                field("5", &live.threads_input, |v| send(A::LiveThreads(v))).width(60),
            ]
            .spacing(8)
            .align_y(Center),
            row![
                label("Throttle between requests (milliseconds):"),
                field("0", &live.throttle_input, |v| send(A::LiveThrottle(v))).width(70),
            ]
            .spacing(8)
            .align_y(Center),
            row![
                label("Stop after this many tokens (0 collects until stopped):"),
                field("0", &live.max_samples_input, |v| send(A::LiveMaxSamples(v))).width(70),
            ]
            .spacing(8)
            .align_y(Center),
            ignore_length,
        ]
        .spacing(10);
        column![
            paper(live_capture_settings, WHITE).padding(17).width(Fill),
            hline(),
            paper(handling, WHITE).padding(17).width(Fill),
            hline(),
            paper(analysis, WHITE).padding(17).width(Fill),
        ]
        .spacing(12)
        .into()
    }
}
