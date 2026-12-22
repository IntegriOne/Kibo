//! Live HTTP Repeater runtime, group send dispatcher, per-tab history,
//! per-tab setting overrides, and Logger/Site Map recording.

use super::{Event, PayloadEncoding, strip};
use crate::{App, Message as M, Tab};
use iced::{Subscription, Task};
use kibo::{
    core::{
        Annotation, Entry, Review, http_message::HttpMessage, http_mode::HttpMode,
        http_service::HttpService,
    },
    race::race_runner::MAX_REQUESTS,
    repeater::{
        group_send::{GroupSend, GroupTabSink},
        http_engine::{
            CancelToken, H1ConnectionPool, H2ConnectionPool, PreparedRequest, RepeaterResponse,
            RepeaterSnapshot, build_group_send_with_sni, format_size_and_timing, prepare_request,
            send_request_with_pools, spawn_sequence_send, to_prepared_tab, write_history,
        },
        settings::{FollowRedirects, RepeaterSettings, SendMode},
        ws_client::WsEvent,
    },
};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// Background worker events pumped into `App` via `repeater_subscription`.
pub(super) enum RuntimeEvent {
    HttpStarted {
        tab_id: usize,
        send_id: usize,
    },
    HttpFinished {
        tab_id: usize,
        send_id: usize,
        request_raw: Vec<u8>,
        service: HttpService,
        result: Result<RepeaterResponse, String>,
    },
    HttpStopWaiting {
        tab_id: usize,
        send_id: usize,
    },
    BatchReport {
        group_id: usize,
        report: kibo::race::race_report::RaceReport,
    },
    GroupDone {
        group_id: usize,
    },
    Ws {
        tab_id: usize,
        session: Arc<()>,
        event: WsEvent,
    },
}

/// Per-HTTP-tab live runtime state (keyed by stable `DraftInfo.number`).
pub(crate) struct TabRuntime {
    pub sending: bool,
    pub active_send_id: Option<usize>,
    pub cancel: Option<CancelToken>,
    pub status: String,
    pub size_timing: String,
    pub last_used_http2: Option<bool>,
    pub response_rev: usize,
    pub history: Vec<RepeaterSnapshot>,
    pub history_pos: Option<usize>,
}

impl super::Tabs {
    pub(crate) fn http_snapshot(&self, tab: Option<usize>) -> Option<(usize, &RepeaterSnapshot)> {
        let rt = self.runtime.http.get(&tab?)?;
        Some((rt.response_rev, rt.history.get(rt.history_pos?)?))
    }
}

impl Default for TabRuntime {
    fn default() -> Self {
        Self {
            sending: false,
            active_send_id: None,
            cancel: None,
            status: "Ready".to_owned(),
            size_timing: String::new(),
            last_used_http2: None,
            response_rev: 0,
            history: Vec::new(),
            history_pos: None,
        }
    }
}

pub(super) struct ActiveGroup {
    pub id: usize,
    pub cancel: CancelToken,
    pub gs: Option<Arc<GroupSend>>,
    pub tabs: Vec<(usize, usize)>,
}

/// Shared Repeater runtime across all open HTTP and WebSocket tabs.
pub(crate) struct RepeaterRuntime {
    pub http: HashMap<usize, TabRuntime>,
    pub(super) ws: HashMap<usize, super::websocket::WsTabRuntime>,
    pub(super) queue: Arc<Mutex<VecDeque<RuntimeEvent>>>,
    pub h1_pool: Arc<H1ConnectionPool>,
    pub h2_pool: Arc<H2ConnectionPool>,
    pub(super) active_group: Option<ActiveGroup>,
    pub last_batch_report: Option<kibo::race::race_report::RaceReport>,
    pub pending_send_after_target: bool,
    next_rev: usize,
}

impl Default for RepeaterRuntime {
    fn default() -> Self {
        Self {
            http: HashMap::new(),
            ws: HashMap::new(),
            queue: Arc::new(Mutex::new(VecDeque::new())),
            h1_pool: Arc::new(H1ConnectionPool::new()),
            h2_pool: Arc::new(H2ConnectionPool::new()),
            active_group: None,
            last_batch_report: None,
            pending_send_after_target: false,
            next_rev: 1,
        }
    }
}

impl RepeaterRuntime {
    pub fn next_revision(&mut self) -> usize {
        self.next_rev = self.next_rev.saturating_add(1);
        self.next_rev
    }

    pub fn has_active_work(&self) -> bool {
        if self.active_group.is_some()
            || self.http.values().any(|t| t.sending)
            || self.ws.values().any(|w| w.connected || w.connecting)
        {
            return true;
        }
        self.queue.lock().map(|q| !q.is_empty()).unwrap_or(false)
    }

    pub fn cleanup_tab(&mut self, tab_id: usize) {
        if let Some(rt) = self.http.remove(&tab_id)
            && let Some(cancel) = rt.cancel
        {
            cancel.cancel();
        }
        if let Some(ws) = self.ws.remove(&tab_id)
            && let Some(sess) = ws.session
        {
            sess.disconnect();
        }
    }

    pub fn reset_all(&mut self) {
        if let Some(group) = self.active_group.take() {
            group.cancel.cancel();
            if let Some(gs) = group.gs {
                gs.cancel();
            }
        }
        for (_, rt) in std::mem::take(&mut self.http) {
            if let Some(cancel) = rt.cancel {
                cancel.cancel();
            }
        }
        for (_, ws) in std::mem::take(&mut self.ws) {
            if let Some(sess) = ws.session {
                sess.disconnect();
            }
        }
        self.h1_pool.clear();
        self.h2_pool.clear();
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
        self.last_batch_report = None;
        self.pending_send_after_target = false;
    }
}

impl Drop for RepeaterRuntime {
    fn drop(&mut self) {
        self.reset_all();
    }
}

struct QueueSink {
    queue: Arc<Mutex<VecDeque<RuntimeEvent>>>,
    group_id: usize,
    tab_meta: Vec<(usize, usize, HttpService, Vec<u8>)>,
    done_sent: AtomicBool,
}

impl QueueSink {
    fn meta(&self, slot: usize) -> Option<&(usize, usize, HttpService, Vec<u8>)> {
        self.tab_meta.get(slot)
    }

    fn emit_group_done(&self) {
        if !self.done_sent.swap(true, Ordering::AcqRel)
            && let Ok(mut q) = self.queue.lock()
        {
            q.push_back(RuntimeEvent::GroupDone {
                group_id: self.group_id,
            });
        }
    }
}

impl Drop for QueueSink {
    fn drop(&mut self) {
        // Always release `active_group` even if a group worker panics or truncates tabs.
        self.emit_group_done();
    }
}

impl GroupTabSink for QueueSink {
    fn mark_sending(&self, tab_index: usize) {
        if let Some((tab_id, send_id, _, _)) = self.meta(tab_index)
            && let Ok(mut q) = self.queue.lock()
        {
            q.push_back(RuntimeEvent::HttpStarted {
                tab_id: *tab_id,
                send_id: *send_id,
            });
        }
    }

    fn show_result(
        &self,
        tab_index: usize,
        result: &kibo::race::outcome::CapturedResult,
        millis: i64,
    ) {
        let Some((tab_id, send_id, svc, raw)) = self.meta(tab_index) else {
            return;
        };
        let Some(resp) = result.response.clone() else {
            self.show_failure(tab_index, &result.error);
            return;
        };
        let used_http2 = resp.raw().starts_with(b"HTTP/2");
        let rep = RepeaterResponse {
            response: resp,
            final_service: result.final_service.clone().unwrap_or_else(|| svc.clone()),
            final_request: result
                .final_request
                .clone()
                .unwrap_or_else(|| HttpMessage::new(raw.clone())),
            used_http2,
            redirects_followed: result.redirects_followed.max(0) as usize,
            remote_ip: result.remote_ip.clone(),
            elapsed_ms: millis.max(0) as u64,
            first_byte_ms: result.first_byte_millis,
            note: result.note.clone(),
        };
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(RuntimeEvent::HttpFinished {
                tab_id: *tab_id,
                send_id: *send_id,
                request_raw: raw.clone(),
                service: svc.clone(),
                result: Ok(rep),
            });
        }
    }

    fn show_failure(&self, tab_index: usize, error: &str) {
        let Some((tab_id, send_id, svc, raw)) = self.meta(tab_index) else {
            return;
        };
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(RuntimeEvent::HttpFinished {
                tab_id: *tab_id,
                send_id: *send_id,
                request_raw: raw.clone(),
                service: svc.clone(),
                result: Err(error.to_owned()),
            });
        }
    }

    fn stop_waiting(&self, tab_index: usize) {
        if let Some((tab_id, send_id, _, _)) = self.meta(tab_index)
            && let Ok(mut q) = self.queue.lock()
        {
            q.push_back(RuntimeEvent::HttpStopWaiting {
                tab_id: *tab_id,
                send_id: *send_id,
            });
        }
    }

    fn finish_report(&self, report: &kibo::race::race_report::RaceReport) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(RuntimeEvent::BatchReport {
                group_id: self.group_id,
                report: report.clone(),
            });
        }
        self.emit_group_done();
    }
}

/// Actions mutating a single tab's per-tab Repeater settings override.
#[derive(Clone, Debug)]
pub enum OverrideChange {
    H1Reuse(bool),
    H2Reuse(bool),
    AlpnOverride(bool),
    UpdateContentLength(bool),
    Unpack(bool),
    NormaliseLineEndings(bool),
    StripConnection(bool),
    FollowRedirects(FollowRedirects),
    RedirectCookies(bool),
    RedirectProtocol(bool),
    StreamTimeout(String),
    RestoreDefaults,
}

impl App {
    /// Subscription that pumps live HTTP, GroupSend, and WebSocket events only when active.
    pub(crate) fn repeater_subscription(&self) -> Subscription<M> {
        if !self.drafts.runtime.has_active_work() {
            return Subscription::none();
        }
        iced::time::every(std::time::Duration::from_millis(50))
            .map(|_| M::DraftAction(Event::PumpRuntime))
    }

    pub(crate) fn tab_id_at(&self, index: usize) -> usize {
        self.project
            .draft_info
            .get(index)
            .map(|i| i.number)
            .filter(|&n| n != 0)
            .unwrap_or(index + 1)
    }

    pub(super) fn active_tab_id(&self) -> usize {
        self.tab_id_at(self.draft)
    }

    pub(super) fn active_http_runtime(&self) -> Option<&TabRuntime> {
        let id = self.active_tab_id();
        self.drafts.runtime.http.get(&id)
    }

    pub(crate) fn live_http_tab(&self) -> Option<usize> {
        (self.tab == Tab::Repeater && !self.drafts.original && !self.socket_tab())
            .then(|| self.active_tab_id())
    }

    pub(crate) fn active_http_snapshot(&self) -> Option<&RepeaterSnapshot> {
        self.drafts
            .http_snapshot(self.live_http_tab())
            .map(|(_, snap)| snap)
    }

    pub(crate) fn active_live_response(&self) -> Option<(usize, &str)> {
        let (rev, snap) = self.drafts.http_snapshot(self.live_http_tab())?;
        Some((rev, &snap.response))
    }

    pub(crate) fn effective_tab_settings(&self, index: usize) -> RepeaterSettings {
        let global = &self.project.repeater_settings;
        self.project
            .draft_info
            .get(index)
            .map_or(*global, |info| info.overrides.resolve(global))
    }

    pub(crate) fn tab_http_mode(&self, index: usize) -> HttpMode {
        self.project
            .draft_info
            .get(index)
            .map_or(HttpMode::Http1, |info| info.http_mode)
    }

    pub(super) fn tab_version_label(&self, index: usize) -> &'static str {
        let id = self.tab_id_at(index);
        if let Some(used_h2) = self
            .drafts
            .runtime
            .http
            .get(&id)
            .and_then(|rt| rt.last_used_http2)
        {
            return if used_h2 { "HTTP/2" } else { "HTTP/1" };
        }
        match self.tab_http_mode(index) {
            HttpMode::Http1 => "HTTP/1",
            HttpMode::Http2 => "HTTP/2",
            HttpMode::Http2IgnoreAlpn => "HTTP/2*",
            HttpMode::Auto => "Auto",
        }
    }

    pub(crate) fn resolve_service_for_tab(&self, index: usize) -> Option<HttpService> {
        let info = self.project.draft_info.get(index)?;
        let origin = info.target_origin.as_deref().or_else(|| {
            info.source
                .and_then(|s| self.project.entries.get(s))
                .map(|_| "")
        });
        if let Some(origin_str) = info.target_origin.as_deref() {
            if let Ok(svc) = origin_str.parse::<HttpService>() {
                return Some(svc);
            }
        }
        if let Some(src_idx) = info.source
            && let Some(entry) = self.project.entries.get(src_idx)
            && let Ok(svc) = entry.origin().parse::<HttpService>()
        {
            return Some(svc);
        }
        let _ = origin;
        // Fallback: infer from Host header when present.
        let raw = self.project.drafts.get(index)?;
        let msg = HttpMessage::new(self.request_encoding(index).bytes(raw).into_owned());
        let host_hdr = msg.header("Host")?;
        let trimmed = host_hdr.trim();
        if trimmed.is_empty() {
            return None;
        }
        format!("http://{trimmed}").parse::<HttpService>().ok()
    }

    pub(crate) fn build_prepared_for_tab(&self, index: usize) -> Option<PreparedRequest> {
        let service = self.resolve_service_for_tab(index)?;
        let raw = self.project.drafts.get(index)?;
        let mode = self.tab_http_mode(index);
        let override_sni = self
            .project
            .draft_info
            .get(index)
            .is_some_and(|i| i.override_sni);
        let settings = self.effective_tab_settings(index);
        let scope = (!self.project.scope.is_empty()).then(|| Arc::new(self.project.scope.clone()));
        let upstream = self.project.upstream_proxies.clone();
        Some(prepare_request(
            &self.request_encoding(index).bytes(raw),
            service,
            mode,
            override_sni,
            settings,
            scope,
            upstream,
        ))
    }

    /// Dispatch Send for the active tab (respecting group `SendMode` when grouped).
    pub(super) fn repeater_send_active(&mut self) -> Task<M> {
        if self.draft >= self.project.drafts.len() || self.draft_hidden() {
            return Task::none();
        }
        if self.socket_tab() {
            self.ws_send_current();
            return Task::none();
        }
        if let Some(group) = self.group(self.draft).cloned()
            && group.send_mode != SendMode::Current
        {
            let members: Vec<usize> = (0..self.project.drafts.len())
                .filter(|&i| self.group(i) == Some(&group) && !self.socket_tab_at(i))
                .collect();
            return self.repeater_send_group(members, group.send_mode);
        }
        self.repeater_send_single(self.draft, true)
    }

    pub(super) fn repeater_send_single(&mut self, index: usize, ask_for_target: bool) -> Task<M> {
        if index >= self.project.drafts.len() || self.socket_tab_at(index) {
            return Task::none();
        }
        self.project.ensure_draft_numbers();
        let tab_id = self.tab_id_at(index);
        if self
            .drafts
            .runtime
            .http
            .get(&tab_id)
            .is_some_and(|rt| rt.sending)
        {
            return Task::none();
        }
        let Some(prepared) = self.build_prepared_for_tab(index) else {
            if ask_for_target && index == self.draft {
                self.drafts.runtime.pending_send_after_target = true;
                return self.strip_event(strip::Command::Show(strip::Dialog::Target));
            }
            let rt = self.drafts.runtime.http.entry(tab_id).or_default();
            rt.status = "No target".to_owned();
            return Task::none();
        };

        let send_id = self.drafts.runtime.next_revision();
        let cancel = CancelToken::new();
        let rt = self.drafts.runtime.http.entry(tab_id).or_default();
        rt.sending = true;
        rt.active_send_id = Some(send_id);
        rt.cancel = Some(cancel.clone());
        rt.status = "Waiting".to_owned();
        rt.size_timing.clear();

        let request_raw = prepared.request.raw().to_vec();
        let service = prepared.service.clone();
        let queue = Arc::clone(&self.drafts.runtime.queue);
        let pool = Arc::clone(&self.drafts.runtime.h1_pool);
        let h2_pool = Arc::clone(&self.drafts.runtime.h2_pool);
        let keep_alive = prepared.settings.h1_reuse;

        if kibo::core::resource_pool::spawn_managed(
            kibo::core::resource_pool::ThreadClass::Io,
            "kibo-repeater-single",
            move || {
                let result = send_request_with_pools(
                    &prepared,
                    &cancel,
                    Some(pool.as_ref()),
                    Some(h2_pool.as_ref()),
                    keep_alive,
                    None,
                );
                if let Ok(mut q) = queue.lock() {
                    q.push_back(RuntimeEvent::HttpFinished {
                        tab_id,
                        send_id,
                        request_raw,
                        service,
                        result,
                    });
                }
            },
        )
        .is_err()
        {
            if let Ok(mut q) = self.drafts.runtime.queue.lock() {
                q.push_back(RuntimeEvent::HttpFinished {
                    tab_id,
                    send_id,
                    request_raw: Vec::new(),
                    service: HttpService::new("", 80, false),
                    result: Err("Could not spawn Repeater worker thread.".into()),
                });
            }
        }
        Task::none()
    }

    pub(super) fn repeater_send_group(&mut self, indices: Vec<usize>, mode: SendMode) -> Task<M> {
        if indices.is_empty() {
            return Task::none();
        }
        if mode == SendMode::Current {
            return self.repeater_send_single(self.draft, true);
        }
        if self.drafts.runtime.active_group.is_some() {
            self.status = "A group send is already running.".into();
            return Task::none();
        }
        self.project.ensure_draft_numbers();

        let mut prepared_items = Vec::new();
        let mut tab_meta = Vec::new();
        for idx in indices {
            if idx >= self.project.drafts.len() || self.socket_tab_at(idx) {
                continue;
            }
            let tab_id = self.tab_id_at(idx);
            if self
                .drafts
                .runtime
                .http
                .get(&tab_id)
                .is_some_and(|rt| rt.sending)
            {
                continue;
            }
            match self.build_prepared_for_tab(idx) {
                Some(prep) => {
                    let raw = prep.request.raw().to_vec();
                    let slot = prepared_items.len();
                    let send_id = self.drafts.runtime.next_revision();
                    tab_meta.push((tab_id, send_id, prep.service.clone(), raw));
                    prepared_items.push((slot, prep));
                }
                None => {
                    let rt = self.drafts.runtime.http.entry(tab_id).or_default();
                    rt.status = "No target".to_owned();
                }
            }
        }
        if prepared_items.is_empty() {
            self.status = "No tabs in group have a target configured.".into();
            return Task::none();
        }

        if mode == SendMode::Parallel && prepared_items.len() > MAX_REQUESTS {
            prepared_items.truncate(MAX_REQUESTS);
            for (skipped_id, _, _, _) in tab_meta.drain(MAX_REQUESTS..) {
                let rt = self.drafts.runtime.http.entry(skipped_id).or_default();
                rt.sending = false;
                rt.cancel = None;
                rt.active_send_id = None;
                rt.status = format!("Skipped (max {MAX_REQUESTS} per group)");
            }
            self.status = format!(
                "Group send capped at {MAX_REQUESTS} tabs; remaining tabs skipped."
            );
        }

        let group_id = self.drafts.runtime.next_revision();
        let cancel = CancelToken::new();
        let mut group_tabs = Vec::with_capacity(tab_meta.len());
        for (tab_id, send_id, _, _) in &tab_meta {
            let rt = self.drafts.runtime.http.entry(*tab_id).or_default();
            rt.sending = true;
            rt.active_send_id = Some(*send_id);
            rt.cancel = Some(cancel.clone());
            rt.status = "Waiting".to_owned();
            rt.size_timing.clear();
            group_tabs.push((*tab_id, *send_id));
        }

        let sink: Arc<dyn GroupTabSink> = Arc::new(QueueSink {
            queue: Arc::clone(&self.drafts.runtime.queue),
            group_id,
            tab_meta,
            done_sent: AtomicBool::new(false),
        });

        match mode {
            SendMode::Current => unreachable!("handled before preparing group tabs"),
            SendMode::SequenceSingle | SendMode::SequenceSeparate => {
                let single_conn = mode == SendMode::SequenceSingle;
                self.drafts.runtime.active_group = Some(ActiveGroup {
                    id: group_id,
                    cancel: cancel.clone(),
                    gs: None,
                    tabs: group_tabs,
                });
                spawn_sequence_send(prepared_items, single_conn, cancel, sink);
            }
            SendMode::Parallel => {
                let first = &prepared_items[0].1;
                let first_settings = first.settings;
                let first_sni = first.override_sni;
                let resolved_sni = first_sni
                    .then(|| first.request.header("Host").map(|h| h.trim().to_owned()))
                    .flatten();
                let scope = first.scope.clone();
                let upstream = first.upstream_proxies.clone();
                let mixed_overrides = prepared_items.iter().skip(1).any(|(_, p)| {
                    p.settings != first_settings
                        || p.override_sni != first_sni
                        || p.upstream_proxies != upstream
                });
                if mixed_overrides {
                    self.status =
                        "Parallel group uses tab 1 settings for shared batch options.".into();
                }
                let gs = build_group_send_with_sni(
                    first_settings,
                    first_sni,
                    resolved_sni,
                    scope,
                    upstream,
                    cancel.clone(),
                );
                let tabs: Vec<_> = prepared_items
                    .iter()
                    .map(|(slot, prep)| to_prepared_tab(*slot, prep))
                    .collect();
                self.drafts.runtime.active_group = Some(ActiveGroup {
                    id: group_id,
                    cancel,
                    gs: Some(Arc::clone(&gs)),
                    tabs: group_tabs,
                });
                if !gs.send(tabs, sink) {
                    self.drafts.runtime.active_group = None;
                    self.status = "A group send is already running.".into();
                }
            }
        }
        Task::none()
    }

    pub(super) fn repeater_send_all(&mut self, parallel: bool) -> Task<M> {
        let indices: Vec<usize> = (0..self.project.drafts.len())
            .filter(|&i| !self.socket_tab_at(i))
            .collect();
        let mode = if parallel {
            SendMode::Parallel
        } else {
            SendMode::SequenceSeparate
        };
        self.repeater_send_group(indices, mode)
    }

    pub(super) fn repeater_cancel_active(&mut self) {
        let tab_id = self.active_tab_id();
        if let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id) {
            if let Some(cancel) = rt.cancel.take() {
                cancel.cancel();
            }
            if rt.sending {
                // Disarm immediately so Send becomes usable again and late A callbacks are dropped.
                rt.sending = false;
                rt.active_send_id = None;
                rt.status = "Cancelled".to_owned();
            }
        }
        if let Some(group) = self.drafts.runtime.active_group.take() {
            group.cancel.cancel();
            if let Some(gs) = group.gs {
                gs.cancel();
            }
            for (gid, gsend_id) in group.tabs {
                if let Some(rt) = self.drafts.runtime.http.get_mut(&gid)
                    && rt.active_send_id == Some(gsend_id)
                {
                    rt.sending = false;
                    rt.cancel = None;
                    rt.active_send_id = None;
                    rt.status = "Cancelled".to_owned();
                }
            }
        }
    }

    pub(crate) fn pump_repeater_runtime(&mut self) -> Task<M> {
        let events: Vec<RuntimeEvent> = {
            let Ok(mut q) = self.drafts.runtime.queue.lock() else {
                return Task::none();
            };
            q.drain(..).collect()
        };
        if events.is_empty() {
            return Task::none();
        }
        let active_id = self.active_tab_id();
        let mut sync_active = false;
        for ev in events {
            match ev {
                RuntimeEvent::HttpStarted { tab_id, send_id } => {
                    if let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id)
                        && rt.active_send_id == Some(send_id)
                    {
                        rt.sending = true;
                        rt.status = "Waiting".to_owned();
                        rt.size_timing.clear();
                    }
                }
                RuntimeEvent::HttpFinished {
                    tab_id,
                    send_id,
                    request_raw,
                    service,
                    result,
                } => {
                    if self
                        .drafts
                        .runtime
                        .http
                        .get(&tab_id)
                        .and_then(|rt| rt.active_send_id)
                        != Some(send_id)
                    {
                        continue;
                    }
                    let rev = self.drafts.runtime.next_revision();
                    match result {
                        Ok(rep) => {
                            let (response_text, response_encoding) =
                                PayloadEncoding::decode(rep.response.raw().to_vec());
                            let status = if rep.redirects_followed > 0 {
                                let base = format!(
                                    "Done (followed {} redirect{})",
                                    rep.redirects_followed,
                                    if rep.redirects_followed == 1 { "" } else { "s" }
                                );
                                if rep.note.is_empty() {
                                    base
                                } else {
                                    format!("{base}. {}", rep.note)
                                }
                            } else if rep.note.is_empty() {
                                "Done".to_owned()
                            } else {
                                format!("Done. {}", rep.note)
                            };
                            let size_timing =
                                format_size_and_timing(rep.response.raw().len(), rep.elapsed_ms);
                            let (request_raw, request_encoding) =
                                PayloadEncoding::decode(request_raw);
                            let mut snap = RepeaterSnapshot::from_exchange(
                                &rep.final_service,
                                &request_raw,
                                &response_text,
                                status.clone(),
                                size_timing.clone(),
                                rep.used_http2,
                            );
                            snap.request_encoding = request_encoding;
                            snap.response_encoding = response_encoding;
                            self.record_repeater_entry(&rep, &snap, tab_id, send_id);

                            let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id) else {
                                continue;
                            };
                            rt.sending = false;
                            rt.cancel = None;
                            rt.active_send_id = None;
                            rt.status = status;
                            rt.size_timing = size_timing;
                            rt.last_used_http2 = Some(rep.used_http2);
                            rt.response_rev = rev;
                            // Truncate forward history if the user had navigated back.
                            if let Some(pos) = rt.history_pos
                                && pos + 1 < rt.history.len()
                            {
                                rt.history.truncate(pos + 1);
                            }
                            rt.history.push(snap);
                            rt.history_pos = Some(rt.history.len() - 1);

                            if tab_id == active_id {
                                // A menu opened over the previous response cannot act on its replacement.
                                if self.tab == Tab::Repeater
                                    && !self.drafts.original
                                    && matches!(
                                        self.popup,
                                        Some(
                                            crate::Popup::Message(true)
                                                | crate::Popup::Editor(
                                                    crate::edit_menu::Menu::Saved(true)
                                                )
                                        )
                                    )
                                {
                                    self.popup = None;
                                }
                                sync_active = true;
                            }
                        }
                        Err(err) => {
                            let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id) else {
                                continue;
                            };
                            rt.sending = false;
                            rt.cancel = None;
                            rt.active_send_id = None;
                            rt.status = if err.eq_ignore_ascii_case("cancelled") {
                                "Cancelled".to_owned()
                            } else {
                                format!("Failed: {err}")
                            };
                            let _ = (request_raw, service);
                        }
                    }
                }
                RuntimeEvent::HttpStopWaiting { tab_id, send_id } => {
                    if let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id)
                        && rt.active_send_id == Some(send_id)
                        && rt.sending
                    {
                        rt.sending = false;
                        rt.cancel = None;
                        rt.active_send_id = None;
                        if rt.status == "Waiting" || rt.status == "Cancelling…" {
                            rt.status = "Not sent".to_owned();
                        }
                    }
                }
                RuntimeEvent::BatchReport { group_id, report } => {
                    if self
                        .drafts
                        .runtime
                        .active_group
                        .as_ref()
                        .is_some_and(|g| g.id == group_id)
                    {
                        self.drafts.runtime.last_batch_report = Some(report);
                    }
                }
                RuntimeEvent::GroupDone { group_id } => {
                    if self
                        .drafts
                        .runtime
                        .active_group
                        .as_ref()
                        .is_some_and(|g| g.id == group_id)
                    {
                        self.drafts.runtime.active_group = None;
                    }
                }
                RuntimeEvent::Ws {
                    tab_id,
                    session,
                    event,
                } => {
                    self.handle_ws_runtime_event(tab_id, &session, event);
                }
            }
        }
        if sync_active {
            self.sync_panes()
        } else {
            Task::none()
        }
    }

    pub(crate) fn record_repeater_entry(
        &mut self,
        rep: &RepeaterResponse,
        snapshot: &RepeaterSnapshot,
        tab_id: usize,
        send_id: usize,
    ) {
        let target = rep.final_request.request_target();
        let target_path = if target.starts_with('/') {
            target
        } else {
            format!("/{target}")
        };
        let url_str = format!("{}{target_path}", rep.final_service.url());
        let Ok(url) = url::Url::parse(&url_str) else {
            return;
        };
        let now = chrono::Local::now().to_rfc3339();
        let entry = Entry {
            transaction_id: Some(format!("repeater:{tab_id}:{send_id}")),
            tool: Some("Repeater".to_owned()),
            response_bytes: Some(rep.response.raw().len()),
            server_ip: rep.remote_ip.parse::<IpAddr>().ok(),
            listener_port: None,
            edited: Some(false),
            time: now.clone(),
            duration_ms: Some(rep.elapsed_ms as f64),
            method: rep.final_request.method(),
            url,
            status: rep.response.status_code(),
            request: snapshot.request.clone(),
            response: snapshot.response.clone(),
            original_request: None,
            original_response: None,
            original_http_encoding: None,
            http_encoding: [snapshot.request_encoding, snapshot.response_encoding],
            annotation: Some(Annotation {
                source_tool: "Repeater".to_owned(),
                saved_at: now,
                caption: String::new(),
                collection: String::new(),
                status: Review::New,
                notes: String::new(),
            }),
            highlight: None,
            frames: Vec::new(),
        };
        self.upsert_history_entry(entry);
        self.mark_dirty();
    }

    pub(super) fn repeater_history_step(&mut self, forward: bool) -> Task<M> {
        let tab_id = self.active_tab_id();
        let target_pos = {
            let Some(rt) = self.drafts.runtime.http.get(&tab_id) else {
                return Task::none();
            };
            let Some(pos) = rt.history_pos else {
                return Task::none();
            };
            if forward {
                (pos + 1 < rt.history.len()).then_some(pos + 1)
            } else {
                pos.checked_sub(1)
            }
        };
        if let Some(pos) = target_pos {
            return self.repeater_history_jump(pos);
        }
        Task::none()
    }

    pub(super) fn repeater_history_jump(&mut self, pos: usize) -> Task<M> {
        let tab_id = self.active_tab_id();
        let rev = self.drafts.runtime.next_revision();
        let (request, service_url, request_encoding) = {
            let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id) else {
                return Task::none();
            };
            let Some(snap) = rt.history.get(pos) else {
                return Task::none();
            };
            rt.history_pos = Some(pos);
            rt.status = snap.status.clone();
            rt.size_timing = snap.size_timing.clone();
            rt.last_used_http2 = Some(snap.used_http2);
            rt.response_rev = rev;
            (
                snap.request.clone(),
                snap.service_url.clone(),
                snap.request_encoding,
            )
        };
        self.popup = None;
        self.drafts.original = false;
        if self.draft < self.project.drafts.len() {
            self.project.drafts[self.draft] = request;
            if let Some(info) = self.project.draft_info.get_mut(self.draft) {
                info.target_origin = Some(service_url);
                info.request_encoding = request_encoding;
            }
            self.load_draft_view();
        }
        self.sync_panes()
    }

    pub(super) fn export_repeater_history(&self) -> Task<M> {
        let tab_id = self.active_tab_id();
        let Some(rt) = self.drafts.runtime.http.get(&tab_id) else {
            return Task::none();
        };
        if rt.history.is_empty() {
            return Task::none();
        }
        let snaps = rt.history.clone();
        Task::perform(
            async move {
                let picked = crate::outputs::REPEATER
                    .async_dialog()
                    .set_title("Save Repeater tab history")
                    .set_file_name("repeater-history.txt")
                    .save_file()
                    .await
                    .map(|f| f.path().to_owned());
                let Some(path) = picked else {
                    return None;
                };
                let write_path = path.clone();
                let res = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-drafts-history-export",
                    move || {
                    write_history(&write_path, &snaps).map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r)
                .map(|()| path);
                Some(res)
            },
            |res| M::DraftAction(Event::HistoryExportFinished(res)),
        )
    }

    pub(super) fn set_group_send_mode(&mut self, index: usize, mode: SendMode) {
        let Some(group_name) = self.group(index).map(|g| g.name.clone()) else {
            return;
        };
        for info in &mut self.project.draft_info {
            if let Some(g) = info.group.as_mut()
                && g.name == group_name
            {
                g.send_mode = mode;
            }
        }
        self.popup = None;
        self.mark_dirty();
    }

    pub(super) fn set_tab_http_mode(&mut self, mode: HttpMode) {
        if let Some(info) = self.project.draft_info.get_mut(self.draft) {
            info.http_mode = mode;
            let tab_id = self.tab_id_at(self.draft);
            if let Some(rt) = self.drafts.runtime.http.get_mut(&tab_id) {
                rt.last_used_http2 = None;
            }
            self.mark_dirty();
        }
        self.popup = None;
    }

    pub(super) fn apply_tab_override(&mut self, change: OverrideChange) {
        let Some(info) = self.project.draft_info.get_mut(self.draft) else {
            return;
        };
        let ov = &mut info.overrides;
        match change {
            OverrideChange::H1Reuse(v) => ov.h1_reuse = Some(v),
            OverrideChange::H2Reuse(v) => ov.h2_reuse = Some(v),
            OverrideChange::AlpnOverride(v) => ov.alpn_override = Some(v),
            OverrideChange::UpdateContentLength(v) => ov.update_content_length = Some(v),
            OverrideChange::Unpack(v) => ov.unpack = Some(v),
            OverrideChange::NormaliseLineEndings(v) => ov.normalise_line_endings = Some(v),
            OverrideChange::StripConnection(v) => ov.strip_connection = Some(v),
            OverrideChange::FollowRedirects(v) => ov.follow_redirects = Some(v),
            OverrideChange::RedirectCookies(v) => ov.redirect_cookies = Some(v),
            OverrideChange::RedirectProtocol(v) => ov.redirect_protocol = Some(v),
            OverrideChange::StreamTimeout(raw) => {
                if let Ok(secs) = raw.trim().parse::<u32>()
                    && secs <= 86_400
                {
                    ov.stream_timeout_secs = Some(secs);
                    self.drafts.strip.error.clear();
                } else {
                    self.drafts.strip.error =
                        "Enter a streaming timeout from 0 to 86400 seconds.".into();
                    return;
                }
            }
            OverrideChange::RestoreDefaults => {
                ov.clear();
                self.drafts.strip.tab_stream_draft = self
                    .project
                    .repeater_settings
                    .stream_timeout_secs
                    .to_string();
                self.drafts.strip.error.clear();
                self.popup = None;
            }
        }
        self.mark_dirty();
    }

    pub(crate) fn history_export_finished(&mut self, result: Option<Result<PathBuf, String>>) {
        match result {
            Some(Ok(path)) => {
                self.status = format!("Saved Repeater history to {}", path.display());
            }
            Some(Err(err)) => {
                self.status = format!("Could not save Repeater history: {err}");
            }
            None => {}
        }
    }
}
