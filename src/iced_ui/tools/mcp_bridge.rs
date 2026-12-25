//! Live desktop bridge implementing `kibo::mcp::mcp_server::McpBridge`.
//!
//! Enforces strict project `Scope` (and optional wildcard `auto_approve_targets`)
//! plus an explicit user-controlled `allow_active_http` toggle (default `false`)
//! before performing any live outbound HTTP request. Also mirrors project
//! `upstream_proxies`, Organizer items, active editor contents, Collaborator
//! state, and queues control toggles (`pause_all_tasks`, `set_proxy_intercepting`,
//! `set_active_editor_text`) for the Iced desktop shell to apply.

use kibo::{
    core::{
        http_message::HttpMessage,
        http_mode::HttpMode,
        http_service::HttpService,
        scope::Scope,
        suite_context::SuiteContext,
        upstream_proxy::UpstreamProxy,
    },
    mcp::mcp_server::{HttpSendResult, McpAccessPolicy, McpBridge},
    oast::interaction::Interaction,
    organizer::organizer_item::OrganizerItem,
    repeater::{
        http_engine::{CancelToken, PreparedRequest, send_request},
        settings::RepeaterSettings,
    },
};
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;
use url::Url;

const MCP_CONNECT_TIMEOUT_MS: u64 = 10_000;
const MCP_READ_TIMEOUT_MS: u64 = 15_000;

#[derive(Clone)]
pub struct CollaboratorBridgeState {
    pub server: String,
    pub correlation_id: String,
    pub interactions: Vec<Interaction>,
}

pub struct PendingAgentToolCall {
    pub name: String,
    pub arguments: Value,
    pub reply: mpsc::Sender<Result<Value, String>>,
}

#[allow(dead_code)]
pub struct DesktopMcpBridge {
    context: Arc<SuiteContext>,
    scope: Arc<RwLock<Scope>>,
    upstream_proxies: Arc<RwLock<Vec<UpstreamProxy>>>,
    auto_approve_targets: Arc<RwLock<Vec<String>>>,
    allow_active_http: Arc<AtomicBool>,
    proxy_intercepting: Arc<AtomicBool>,
    tasks_paused: Arc<AtomicBool>,
    pending_task_running: Arc<Mutex<Option<bool>>>,
    pending_intercept: Arc<Mutex<Option<bool>>>,
    active_editor_raw: Arc<RwLock<Option<Vec<u8>>>>,
    pending_editor_text: Arc<Mutex<Option<String>>>,
    organizer: Arc<RwLock<Vec<OrganizerItem>>>,
    collaborator: Arc<RwLock<Option<CollaboratorBridgeState>>>,
    pending_agent_calls: Arc<Mutex<VecDeque<PendingAgentToolCall>>>,
}

#[allow(dead_code)]
impl DesktopMcpBridge {
    pub fn new(context: Arc<SuiteContext>, scope: Scope) -> Self {
        Self {
            context,
            scope: Arc::new(RwLock::new(scope)),
            upstream_proxies: Arc::new(RwLock::new(Vec::new())),
            auto_approve_targets: Arc::new(RwLock::new(Vec::new())),
            allow_active_http: Arc::new(AtomicBool::new(false)),
            proxy_intercepting: Arc::new(AtomicBool::new(false)),
            tasks_paused: Arc::new(AtomicBool::new(false)),
            pending_task_running: Arc::new(Mutex::new(None)),
            pending_intercept: Arc::new(Mutex::new(None)),
            active_editor_raw: Arc::new(RwLock::new(None)),
            pending_editor_text: Arc::new(Mutex::new(None)),
            organizer: Arc::new(RwLock::new(Vec::new())),
            collaborator: Arc::new(RwLock::new(None)),
            pending_agent_calls: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Enable or disable live HTTP requests from MCP clients (default `false`).
    pub fn set_allow_active_http(&self, enabled: bool) {
        self.allow_active_http.store(enabled, Ordering::Release);
    }

    pub fn allow_active_http(&self) -> bool {
        self.allow_active_http.load(Ordering::Acquire)
    }

    pub fn allow_active_http_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.allow_active_http)
    }

    pub fn set_scope(&self, next: Scope) {
        if let Ok(mut guard) = self.scope.write() {
            *guard = next;
        }
    }

    pub fn set_upstream_proxies(&self, proxies: Vec<UpstreamProxy>) {
        if let Ok(mut guard) = self.upstream_proxies.write() {
            *guard = proxies;
        }
    }

    pub fn set_auto_approve_targets(&self, targets: Vec<String>) {
        if let Ok(mut guard) = self.auto_approve_targets.write() {
            *guard = targets;
        }
    }

    pub fn set_organizer_items(&self, items: Vec<OrganizerItem>) {
        if let Ok(mut guard) = self.organizer.write() {
            *guard = items;
        }
    }

    pub fn set_active_editor_snapshot(&self, raw: Option<Vec<u8>>) {
        if let Ok(mut guard) = self.active_editor_raw.write() {
            *guard = raw;
        }
    }

    pub fn set_collaborator_state(&self, state: Option<CollaboratorBridgeState>) {
        if let Ok(mut guard) = self.collaborator.write() {
            *guard = state;
        }
    }

    pub fn take_pending_task_running(&self) -> Option<bool> {
        self.pending_task_running.lock().ok()?.take()
    }

    pub fn take_pending_intercept(&self) -> Option<bool> {
        self.pending_intercept.lock().ok()?.take()
    }

    pub fn take_pending_editor_text(&self) -> Option<String> {
        self.pending_editor_text.lock().ok()?.take()
    }

    pub fn drain_pending_agent_calls(&self) -> Vec<PendingAgentToolCall> {
        self.pending_agent_calls
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn context(&self) -> &Arc<SuiteContext> {
        &self.context
    }

    fn check_in_scope_or_approved(&self, service: &HttpService) -> Result<Option<Scope>, String> {
        let url_str = format!(
            "{}://{}:{}/",
            service.protocol(),
            service.host(),
            service.port()
        );
        let url = Url::parse(&url_str)
            .map_err(|_| "MCP_SCOPE: invalid target service URL".to_string())?;
        let auto_targets = self
            .auto_approve_targets
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let policy = McpAccessPolicy {
            auto_approve_targets: auto_targets,
            ..McpAccessPolicy::default()
        };
        let guard = self
            .scope
            .read()
            .map_err(|_| "MCP_SCOPE: scope lock poisoned".to_string())?;
        if !guard.is_empty() && guard.contains(&url) {
            return Ok(Some(guard.clone()));
        }
        if policy.is_target_auto_approved(service.host(), service.port()) {
            return Ok(None);
        }
        Err(format!(
            "MCP_SCOPE_DENIED: target {url} is outside the authorized project scope"
        ))
    }
}

impl McpBridge for DesktopMcpBridge {
    fn pause_all_tasks(&self) -> bool {
        self.tasks_paused.store(true, Ordering::Release);
        if let Ok(mut guard) = self.pending_task_running.lock() {
            *guard = Some(false);
        }
        true
    }

    fn resume_all_tasks(&self) -> bool {
        self.tasks_paused.store(false, Ordering::Release);
        if let Ok(mut guard) = self.pending_task_running.lock() {
            *guard = Some(true);
        }
        true
    }

    fn set_proxy_intercepting(&self, intercepting: bool) -> bool {
        self.proxy_intercepting.store(intercepting, Ordering::Release);
        if let Ok(mut guard) = self.pending_intercept.lock() {
            *guard = Some(intercepting);
        }
        true
    }

    fn active_editor_message(&self) -> Result<HttpMessage, String> {
        let guard = self
            .active_editor_raw
            .read()
            .map_err(|_| "Editor lock poisoned.".to_string())?;
        let Some(raw) = guard.as_ref() else {
            return Err("No focused HTTP message editor.".to_string());
        };
        Ok(HttpMessage::new(raw.clone()))
    }

    fn set_active_editor_text(&self, text: &str) -> Result<(), String> {
        if let Ok(mut guard) = self.active_editor_raw.write() {
            *guard = Some(text.as_bytes().to_vec());
        }
        if let Ok(mut guard) = self.pending_editor_text.lock() {
            *guard = Some(text.to_owned());
        }
        Ok(())
    }

    fn collaborator_payload_host(&self, custom_data: Option<&str>) -> Option<(String, String)> {
        let guard = self.collaborator.read().ok()?;
        let state = guard.as_ref()?;
        let nonce = custom_data
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "probe".to_owned());
        let host = format!("{}{}.{}", state.correlation_id, nonce, state.server);
        Some((host, state.correlation_id.clone()))
    }

    fn collaborator_interactions(&self) -> Result<(String, Vec<Interaction>), String> {
        let guard = self
            .collaborator
            .read()
            .map_err(|_| "Collaborator lock poisoned.".to_string())?;
        let Some(state) = guard.as_ref() else {
            return Err(
                "Collaborator is not running. Start it in the Collaborator tab first.".to_string(),
            );
        };
        Ok((state.correlation_id.clone(), state.interactions.clone()))
    }

    fn send_http(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        mode: HttpMode,
    ) -> Result<HttpSendResult, String> {
        if !self.allow_active_http() {
            return Err(
                "MCP_HTTP_DISABLED: enable active HTTP tools in the MCP tab first.".to_string(),
            );
        }
        let scope = self.check_in_scope_or_approved(service)?;
        let proxies = self
            .upstream_proxies
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let prepared = PreparedRequest {
            service: service.clone(),
            request: request.clone(),
            settings: RepeaterSettings::default(),
            http_mode: mode,
            override_sni: false,
            scope: scope.map(Arc::new),
            upstream_proxies: proxies,
            connect_timeout_ms: MCP_CONNECT_TIMEOUT_MS,
            read_timeout_ms: MCP_READ_TIMEOUT_MS,
        };
        let cancel = CancelToken::new();
        let sent = send_request(&prepared, &cancel, None, false)?;
        Ok(HttpSendResult {
            response: sent.response,
            duration_ms: sent.elapsed_ms as i64,
            note: "sent via DesktopMcpBridge (scope-checked)".to_string(),
        })
    }

    fn organizer_items(&self) -> Option<Vec<OrganizerItem>> {
        self.organizer.read().ok().map(|v| v.clone())
    }

    fn call_agent_tool(&self, name: &str, arguments: &Value) -> Option<Result<Value, String>> {
        let is_active_network = kibo::agents::tools::find_tool_spec(name)
            .map(|s| s.risk == kibo::agents::tools::RiskTier::NetworkActive)
            .unwrap_or(name == "test_endpoint");
        if is_active_network && !self.allow_active_http() {
            return Some(Err(
                "MCP_HTTP_DISABLED: enable active HTTP tools in the MCP tab first.".to_string(),
            ));
        }
        let (tx, rx) = mpsc::channel();
        {
            let Ok(mut q) = self.pending_agent_calls.lock() else {
                return Some(Err("MCP bridge queue lock poisoned.".to_string()));
            };
            q.push_back(PendingAgentToolCall {
                name: name.to_owned(),
                arguments: arguments.clone(),
                reply: tx,
            });
        }
        match rx.recv_timeout(Duration::from_secs(90)) {
            Ok(res) => Some(res),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Some(Err(format!("Agent tool '{name}' timed out waiting for Kibo UI.")))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Some(Err(format!("Kibo desktop session closed before '{name}' completed.")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn desktop_mcp_bridge_blocks_disabled_and_out_of_scope_and_allows_in_scope() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test server");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmcp-ok!",
                );
                let _ = stream.flush();
            }
        });

        let mut scope = Scope::default();
        scope
            .add(&format!("http://127.0.0.1:{port}/"), false, false)
            .expect("add scope");
        let ctx = SuiteContext::new(Arc::new(kibo::core::settings::Settings::default()))
            .expect("suite context");
        let bridge = DesktopMcpBridge::new(Arc::new(ctx), scope);
        let in_scope = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(
            b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_vec(),
        );

        // Default off: refuses outbound HTTP.
        let err = bridge
            .send_http(&in_scope, &req, HttpMode::Http1)
            .expect_err("must block when disabled");
        assert!(err.contains("MCP_HTTP_DISABLED"), "{err}");

        bridge.set_allow_active_http(true);

        // Out of scope: refuses without connecting.
        let out_scope = HttpService::new("example.invalid", 80, false);
        let err = bridge
            .send_http(&out_scope, &req, HttpMode::Http1)
            .expect_err("must reject out-of-scope");
        assert!(err.contains("MCP_SCOPE_DENIED"), "{err}");

        // In scope: succeeds against local server.
        let ok = bridge
            .send_http(&in_scope, &req, HttpMode::Http1)
            .expect("in-scope request must succeed");
        assert_eq!(ok.response.status_code(), 200);
        assert!(String::from_utf8_lossy(ok.response.body()).contains("mcp-ok!"));
        let _ = handle.join();
    }

    #[test]
    fn desktop_mcp_bridge_queues_controls_editor_and_collaborator() {
        let ctx = SuiteContext::new(Arc::new(kibo::core::settings::Settings::default()))
            .expect("suite context");
        let bridge = DesktopMcpBridge::new(Arc::new(ctx), Scope::default());
        assert!(bridge.pause_all_tasks());
        assert_eq!(bridge.take_pending_task_running(), Some(false));
        assert!(bridge.resume_all_tasks());
        assert_eq!(bridge.take_pending_task_running(), Some(true));
        assert!(bridge.set_proxy_intercepting(true));
        assert_eq!(bridge.take_pending_intercept(), Some(true));

        assert!(bridge.active_editor_message().is_err());
        bridge
            .set_active_editor_text("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        assert_eq!(
            bridge.take_pending_editor_text().as_deref(),
            Some("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        );
        assert!(bridge.active_editor_message().is_ok());

        assert!(bridge.collaborator_payload_host(None).is_none());
        bridge.set_collaborator_state(Some(CollaboratorBridgeState {
            server: "oast.example".into(),
            correlation_id: "abc123".into(),
            interactions: Vec::new(),
        }));
        let (host, corr) = bridge.collaborator_payload_host(Some("test")).unwrap();
        assert_eq!(host, "abc123test.oast.example");
        assert_eq!(corr, "abc123");
        let (c2, items) = bridge.collaborator_interactions().unwrap();
        assert_eq!(c2, "abc123");
        assert!(items.is_empty());
    }
}
