use super::*;
#[path = "mcp_bridge.rs"]
pub mod bridge;
use iced::widget::{checkbox, column};
use kibo::{
    core::{scope::Scope, suite_context::SuiteContext, upstream_proxy::UpstreamProxy},
    mcp::mcp_server::{
        McpAccessPolicy, McpBridge, McpServer, TEXT_TOOLS, is_valid_auto_approve_target,
        tool_catalog,
    },
    organizer::organizer_item::OrganizerItem,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};

const DEFAULT_PORT: u16 = 9877;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Startup {
    port: u16,
    enabled: bool,
}

impl Default for Startup {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Event {
    Port(String),
    AutoStart(bool),
    Toggle,
    Stopped,
    CopyToken,
    FullAccess(bool),
    AllowHttp(bool),
    AllowHttpHistory(bool),
    AllowWsHistory(bool),
    AllowOrganizer(bool),
    AllowConfigEdit(bool),
    AutoApproveTargets(String),
    PollAgentCalls,
}

pub struct Panel {
    pub(crate) startup: Startup,
    port: String,
    server: Option<Arc<McpServer>>,
    bridge: Option<Arc<bridge::DesktopMcpBridge>>,
    context: Option<Arc<SuiteContext>>,
    stopping: bool,
    error: Option<String>,
    last: Arc<Mutex<String>>,
    full_access: bool,
    allow_http: bool,
    policy: McpAccessPolicy,
    auto_approve_input: String,
    cached_scope: Scope,
    cached_proxies: Vec<UpstreamProxy>,
    cached_organizer: Vec<OrganizerItem>,
    pending_agent_replies: HashMap<String, mpsc::Sender<Result<serde_json::Value, String>>>,
    next_agent_call_id: u64,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            startup: Startup::default(),
            port: DEFAULT_PORT.to_string(),
            server: None,
            bridge: None,
            context: None,
            stopping: false,
            error: None,
            last: Arc::default(),
            full_access: false,
            allow_http: false,
            policy: McpAccessPolicy::desktop_default(),
            auto_approve_input: String::new(),
            cached_scope: Scope::default(),
            cached_proxies: Vec::new(),
            cached_organizer: Vec::new(),
            pending_agent_replies: HashMap::new(),
            next_agent_call_id: 1,
        }
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.close();
        }
    }
}

impl Panel {
    pub(crate) fn restore(&mut self, startup: Startup) {
        if self.server.is_some() || self.stopping || self.full_access {
            return;
        }
        self.startup = startup;
        self.port = startup.port.to_string();
        if startup.enabled {
            self.start_selected_port();
        }
    }

    fn start_selected_port(&mut self) {
        match self.port.parse::<u16>() {
            Ok(port @ 1024..) => self.start(port),
            _ => self.error = Some("Enter a port from 1024 to 65535.".into()),
        }
    }

    pub fn subscription(&self, visible: bool) -> Subscription<M> {
        if self.server.is_some() && self.bridge.is_some() {
            iced::time::every(std::time::Duration::from_millis(50))
                .map(|_| M::Mcp(Event::PollAgentCalls))
        } else if visible && self.server.is_some() {
            iced::time::every(std::time::Duration::from_millis(500)).map(|_| M::Ignore)
        } else {
            Subscription::none()
        }
    }

    pub fn attach_context(&mut self, ctx: Arc<SuiteContext>) {
        self.context = Some(ctx);
    }

    pub fn sync_project(
        &mut self,
        scope: &Scope,
        upstream_proxies: &[UpstreamProxy],
        organizer: Vec<OrganizerItem>,
    ) {
        self.cached_scope = scope.clone();
        self.cached_proxies = upstream_proxies.to_vec();
        self.cached_organizer = organizer;
        if let Some(b) = &self.bridge {
            b.set_scope(self.cached_scope.clone());
            b.set_upstream_proxies(self.cached_proxies.clone());
            b.set_organizer_items(self.cached_organizer.clone());
            b.set_allow_active_http(self.allow_http);
            b.set_auto_approve_targets(self.policy.auto_approve_targets.clone());
        }
    }

    pub fn take_pending_task_running(&self) -> Option<bool> {
        self.bridge.as_ref()?.take_pending_task_running()
    }

    pub fn take_pending_intercept(&self) -> Option<bool> {
        self.bridge.as_ref()?.take_pending_intercept()
    }

    #[allow(dead_code)]
    pub fn take_pending_editor_text(&self) -> Option<String> {
        self.bridge.as_ref()?.take_pending_editor_text()
    }

    pub fn drain_pending_agent_calls(&self) -> Vec<bridge::PendingAgentToolCall> {
        self.bridge
            .as_ref()
            .map(|b| b.drain_pending_agent_calls())
            .unwrap_or_default()
    }

    pub fn alloc_agent_call_id(&mut self) -> String {
        let id = self.next_agent_call_id;
        self.next_agent_call_id = self.next_agent_call_id.saturating_add(1);
        format!("mcp-{id}")
    }

    pub fn register_pending_agent_reply(
        &mut self,
        call_id: String,
        reply: mpsc::Sender<Result<serde_json::Value, String>>,
    ) {
        self.pending_agent_replies.insert(call_id, reply);
    }

    pub fn take_pending_agent_reply(
        &mut self,
        call_id: &str,
    ) -> Option<mpsc::Sender<Result<serde_json::Value, String>>> {
        self.pending_agent_replies.remove(call_id)
    }

    fn apply_policy_live(&self) {
        if let Some(server) = &self.server {
            server.set_access_policy(self.policy.clone());
        }
        if let Some(b) = &self.bridge {
            b.set_allow_active_http(self.allow_http);
            b.set_auto_approve_targets(self.policy.auto_approve_targets.clone());
        }
    }

    fn start(&mut self, port: u16) {
        self.last = Arc::default();
        let last = Arc::clone(&self.last);
        let listener = Arc::new(move |tool: &str, allowed: bool| {
            let verdict = if allowed { "allowed" } else { "denied" };
            let now = chrono::Local::now();
            if let Ok(mut value) = last.lock() {
                *value = format!("{tool} ({verdict}) at {}", now.format("%H:%M:%S"));
            }
        });
        let started = if self.full_access {
            let ctx = match self.context.clone() {
                Some(c) => c,
                None => match SuiteContext::new(Arc::default()) {
                    Ok(c) => {
                        let arc = Arc::new(c);
                        self.context = Some(Arc::clone(&arc));
                        arc
                    }
                    Err(err) => {
                        self.error = Some(format!("Could not start: {err}"));
                        return;
                    }
                },
            };
            let b = Arc::new(bridge::DesktopMcpBridge::new(
                Arc::clone(&ctx),
                self.cached_scope.clone(),
            ));
            b.set_upstream_proxies(self.cached_proxies.clone());
            b.set_organizer_items(self.cached_organizer.clone());
            b.set_allow_active_http(self.allow_http);
            b.set_auto_approve_targets(self.policy.auto_approve_targets.clone());
            match McpServer::bind(ctx, port, Arc::clone(&b) as Arc<dyn McpBridge>) {
                Ok(server) => {
                    server.set_access_policy(self.policy.clone());
                    server.set_tool_call_listener(listener);
                    self.bridge = Some(b);
                    Ok(server)
                }
                Err(e) => Err(e),
            }
        } else {
            self.bridge = None;
            McpServer::bind_text_tools(port, listener)
        };
        match started {
            Ok(server) => {
                self.error = None;
                self.port = server.port().to_string();
                if !self.full_access {
                    self.startup.port = server.port();
                }
                self.server = Some(server);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                self.error = Some(format!("Port {port} is in use. Choose another port."));
            }
            Err(err) => self.error = Some(format!("Could not start: {err}")),
        }
    }

    pub fn update(&mut self, event: Event) -> Task<M> {
        let idle = self.server.is_none() && !self.stopping;
        match event {
            Event::Port(s) if idle && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()) => {
                self.port = s;
                self.error = None;
            }
            Event::AutoStart(enabled) => self.startup.enabled = enabled,
            Event::FullAccess(on) if idle => {
                self.full_access = on;
                self.error = None;
            }
            Event::AllowHttp(on) => {
                self.allow_http = on;
                self.apply_policy_live();
            }
            Event::AllowHttpHistory(on) => {
                self.policy.allow_http_history = on;
                self.apply_policy_live();
            }
            Event::AllowWsHistory(on) => {
                self.policy.allow_websocket_history = on;
                self.apply_policy_live();
            }
            Event::AllowOrganizer(on) => {
                self.policy.allow_organizer = on;
                self.apply_policy_live();
            }
            Event::AllowConfigEdit(on) => {
                self.policy.allow_config_editing = on;
                self.apply_policy_live();
            }
            Event::AutoApproveTargets(text) => {
                self.auto_approve_input = text.clone();
                self.policy.auto_approve_targets = text
                    .split(',')
                    .map(str::trim)
                    .filter(|t| is_valid_auto_approve_target(t))
                    .map(str::to_owned)
                    .collect();
                self.apply_policy_live();
            }
            Event::Toggle if !self.stopping => {
                if let Some(server) = self.server.take() {
                    self.bridge = None;
                    self.stopping = true;
                    return Task::perform(
                        async move {
                            kibo::core::resource_pool::spawn_blocking_managed(
                                kibo::core::resource_pool::ThreadClass::Io,
                                "ui-mcp-close",
                                move || server.close(),
                            )
                            .await
                        },
                        |_| M::Mcp(Event::Stopped),
                    );
                }
                self.start_selected_port();
            }
            Event::Stopped => self.stopping = false,
            Event::CopyToken if self.full_access => {
                if let Some(server) = &self.server {
                    return iced::clipboard::write(server.token().to_owned());
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub fn view(&self) -> View<'_> {
        let running = self.server.is_some();
        let idle = !running && !self.stopping;
        let status = if self.stopping {
            "Stopping…"
        } else if running {
            "Running"
        } else {
            "Stopped"
        };
        let controls = row![
            row![
                label("Port"),
                field("", &self.port, |s| M::Mcp(Event::Port(s)))
                    .on_input_maybe(idle.then_some(|s| M::Mcp(Event::Port(s))))
                    .on_submit_maybe(idle.then_some(M::Mcp(Event::Toggle)))
                    .width(72),
                btn(if running { "Stop" } else { "Start" }, M::Ignore)
                    .on_press_maybe((!self.stopping).then_some(M::Mcp(Event::Toggle))),
            ]
            .spacing(8)
            .align_y(Center),
            checkbox(self.startup.enabled)
                .label("Start text tools with Kibo")
                .on_toggle(|on| M::Mcp(Event::AutoStart(on)))
                .size(14),
        ]
        .spacing(14)
        .align_y(Center)
        .wrap();
        let mut content = column![
            row![title("Local MCP server").size(18), bold(status)]
                .align_y(Center)
                .spacing(12),
            controls,
        ]
        .width(Fill)
        .spacing(10);
        if let Some(error) = &self.error {
            content = content.push(label(error));
        }
        if let Some(server) = &self.server {
            let endpoint = server.endpoint();
            let mut address = row![
                mono(endpoint.clone()),
                btn("Copy endpoint", M::Copy(endpoint)),
            ]
            .spacing(8)
            .align_y(Center);
            if self.full_access {
                address = address.push(btn("Copy access token", M::Mcp(Event::CopyToken)));
            }
            content = content.push(paper(address.wrap(), BG).padding(10).width(Fill));
        }
        if !self.full_access {
            content = content.push(label(
                "No token needed. Agents can only convert text they supply. No project data is shared.",
            ));
        }
        if running
            && let Ok(last) = self.last.lock()
            && !last.is_empty()
        {
            content = content.push(label(format!("Last call  ·  {last}")).size(12));
        }
        let total = tool_catalog(false).count();
        let local = tool_catalog(true).count();
        content = content
            .push(hline())
            .push(title(format!("Tools ({total})")))
            .push(bold(format!("Text conversions ({local})")));
        for tool in tool_catalog(true) {
            content = content.push(
                row![mono(tool.name).width(150), label(tool.description)]
                    .spacing(6)
                    .align_y(Center)
                    .wrap(),
            );
        }
        content = content
            .push(hline())
            .push(bold(format!("Project tools ({})", total - local)))
            .push(
                checkbox(self.full_access)
                    .label("Project access (token required)")
                    .on_toggle_maybe(idle.then_some(|on| M::Mcp(Event::FullAccess(on))))
                    .size(14),
            );
        if self.full_access {
            content = content
                .push(
                    row![
                        checkbox(self.policy.allow_http_history)
                            .label("HTTP history")
                            .on_toggle(|on| M::Mcp(Event::AllowHttpHistory(on)))
                            .size(14),
                        checkbox(self.policy.allow_websocket_history)
                            .label("WebSocket history")
                            .on_toggle(|on| M::Mcp(Event::AllowWsHistory(on)))
                            .size(14),
                        checkbox(self.policy.allow_organizer)
                            .label("Organizer")
                            .on_toggle(|on| M::Mcp(Event::AllowOrganizer(on)))
                            .size(14),
                        checkbox(self.allow_http)
                            .label("Active HTTP (in-scope)")
                            .on_toggle(|on| M::Mcp(Event::AllowHttp(on)))
                            .size(14),
                        checkbox(self.policy.allow_config_editing)
                            .label("Config editing")
                            .on_toggle(|on| M::Mcp(Event::AllowConfigEdit(on)))
                            .size(14),
                    ]
                    .spacing(12)
                    .wrap(),
                )
                .push(
                    row![
                        label("Auto-approve targets"),
                        field(
                            "example.com, *.api.example.com, 127.0.0.1:8080",
                            &self.auto_approve_input,
                            |s| M::Mcp(Event::AutoApproveTargets(s))
                        ),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
        } else {
            content =
                content.push(label("These tools are unavailable to local text clients.").size(12));
        }
        for tool in tool_catalog(false).filter(|t| !TEXT_TOOLS.contains(&t.name)) {
            let access = if tool.read_only {
                "Read-only"
            } else {
                "Changes state"
            };
            content = content.push(
                row![mono(tool.name).size(13).width(300), label(access).size(12)]
                    .spacing(12)
                    .align_y(Center)
                    .wrap(),
            );
        }
        let body = container(content.max_width(840)).center_x(Fill).padding(16);
        scrollable(body).width(Fill).height(Fill).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestLayout;
    use iced::futures::StreamExt;
    use kibo::mcp::mcp_server::TOOLS;
    use serde_json::{Value, json};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };

    #[test]
    fn invalid_and_busy_ports_never_change_the_project_or_start_the_service() {
        let mut app = App::default();
        let busy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        for port in [
            "1023".to_owned(),
            "65536".to_owned(),
            busy.local_addr().unwrap().port().to_string(),
        ] {
            let _ = app.update(M::Mcp(Event::Port(port)));
            let _ = app.update(M::Mcp(Event::Toggle));
            assert!(app.tools.mcp.server.is_none());
            assert!(app.tools.mcp.error.is_some());
            assert_eq!(app.settings.store.mcp.port, DEFAULT_PORT);
            assert!(!app.dirty);
        }
        let _ = app.update(M::Mcp(Event::Port("65535".into())));
        let _ = app.update(M::Mcp(Event::Port("655350".into())));
        assert_eq!(app.tools.mcp.port, "65535");
    }

    #[test]
    fn local_settings_restore_the_port_without_project_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut store = crate::settings::Store::default();
        assert!(store.mcp.enabled);
        let mut panel = Panel::default();
        panel.start(0);
        let port = panel.server.as_ref().unwrap().port();
        store.mcp = panel.startup;
        store.save(&path).unwrap();
        drop(panel);

        let mut restored = Panel::default();
        restored.restore(crate::settings::Store::load(&path).unwrap().mcp);
        assert_eq!(restored.server.as_ref().unwrap().port(), port);
        assert!(restored.bridge.is_none() && !restored.full_access);
        let _ = restored.update(Event::AutoStart(false));
        store.mcp = restored.startup;
        store.save(&path).unwrap();
        drop(restored);

        let mut stopped = Panel::default();
        stopped.restore(crate::settings::Store::load(&path).unwrap().mcp);
        assert_eq!(stopped.port, port.to_string());
        assert!(stopped.server.is_none() && stopped.error.is_none());
    }

    #[test]
    fn local_panel_discloses_the_runtime_catalog_and_access_boundary() {
        let mut app = App::default();
        app.go(Tab::Mcp, 0);
        app.tools.mcp.start(0);
        app.height = 4200. * app.zoom;
        let view = TestLayout::window(&app, app.main_window);
        assert!(view.has_exact("Running"));
        assert!(view.has_exact("Copy endpoint"));
        assert!(!view.has_exact("Copy access token"));
        assert!(view.has_exact(&format!("Tools ({})", TOOLS.len())));
        for tool in TOOLS.iter() {
            assert!(view.has_exact(tool.name), "missing {}", tool.name);
        }
        for (width, height) in [(360., 460.), (1280., 720.)] {
            let size = iced::Size::new(width, height);
            let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
            let mut ui = iced_runtime::UserInterface::build(
                app.tools.mcp.view(),
                size,
                Default::default(),
                &mut renderer,
            );
            let mut layout = TestLayout::default();
            ui.operate(&renderer, &mut layout);
            for name in [
                "Running",
                "Stop",
                "Copy endpoint",
                "Start text tools with Kibo",
            ] {
                let bounds = layout.rect(name, 0);
                assert!(
                    bounds.x >= 0. && bounds.x + bounds.width <= width,
                    "{name} {bounds:?}"
                );
                assert!(
                    bounds.y >= 0. && bounds.y + bounds.height <= height,
                    "{name} {bounds:?}"
                );
            }
        }
    }

    fn post(port: u16, headers: &str, method: &str, params: Value) -> String {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(raw.as_bytes()).unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn project_listener_still_requires_authentication() {
        let mut panel = Panel::default();
        let _ = panel.update(Event::FullAccess(true));
        panel.start(0);
        let port = panel.server.as_ref().unwrap().port();
        for headers in ["", "Authorization: Bearer invalid\r\n"] {
            assert!(post(port, headers, "tools/list", json!({})).starts_with("HTTP/1.1 401"));
        }
    }

    #[tokio::test]
    async fn local_text_panel_only_serves_text_conversions_without_a_token() {
        let mut panel = Panel::default();
        panel.start(0);
        let server = panel.server.as_ref().unwrap();
        let port = server.port();
        assert_eq!(server.endpoint(), format!("http://127.0.0.1:{port}/mcp"));
        assert!(
            post(
                port,
                "Origin: https://example.org\r\n",
                "tools/list",
                json!({})
            )
            .starts_with("HTTP/1.1 403")
        );
        let rpc = |method, params| {
            let reply = post(port, "", method, params);
            assert!(reply.starts_with("HTTP/1.1 200"));
            let body = reply.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str::<Value>(body).unwrap()["result"].take()
        };
        assert!(rpc("initialize", json!({}))["capabilities"]["tools"].is_object());
        let list = rpc("tools/list", json!({}));
        let names = list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            ["url_encode", "url_decode", "base64_encode", "base64_decode"]
        );
        let encoded = rpc(
            "tools/call",
            json!({"name":"base64_encode","arguments":{"text":"Hello"}}),
        );
        assert_eq!(encoded["structuredContent"]["text"], "SGVsbG8=");
        assert!(
            panel
                .last
                .lock()
                .unwrap()
                .starts_with("base64_encode (allowed)")
        );
        let denied = rpc("tools/call", json!({"name":"get_http_traffics"}));
        assert_eq!(denied["isError"], true);
        assert!(panel.last.lock().unwrap().contains("(denied)"));
        let _ = panel.update(Event::Port("1024".into()));
        assert_eq!(panel.port, port.to_string());
        let mut stream = iced_runtime::task::into_stream(panel.update(Event::Toggle)).unwrap();
        assert!(panel.stopping);
        while let Some(iced_runtime::Action::Output(M::Mcp(e))) = stream.next().await {
            let _ = panel.update(e);
        }
        assert!(!panel.stopping && panel.server.is_none());
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[tokio::test]
    async fn project_mode_uses_the_runtime_catalog_and_enforces_live_toggles() {
        let mut panel = Panel::default();
        let _ = panel.update(Event::FullAccess(true));
        let _ = panel.update(Event::AutoApproveTargets(
            "*.example.com, invalid host, 127.0.0.1:8080".into(),
        ));
        assert_eq!(
            panel.policy.auto_approve_targets,
            vec!["*.example.com", "127.0.0.1:8080"]
        );
        panel.start(0);
        let server = panel.server.as_ref().unwrap();
        let port = server.port();
        let token = server.token().to_owned();
        let call = |method: &str, params: Value| {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(raw.as_bytes()).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            let reply_body = response.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str::<Value>(reply_body).unwrap()["result"].take()
        };
        let list = call("tools/list", json!({}));
        assert_eq!(list["tools"].as_array().unwrap().len(), TOOLS.len());
        // Least privilege default: HTTP history (now via Agent's search_http_proxy)
        // is denied until toggled on, and removed duplicates return an error.
        assert_eq!(
            call(
                "tools/call",
                json!({"name":"get_http_traffics","arguments":{}})
            )["isError"],
            true
        );
        assert_eq!(
            call(
                "tools/call",
                json!({"name":"search_http_proxy","arguments":{}})
            )["isError"],
            true
        );
        let _ = panel.update(Event::AllowHttpHistory(true));
        let token_bg = token.clone();
        let handle = std::thread::spawn(move || {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let body = json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"search_http_proxy","arguments":{"query":"example"}}
            })
            .to_string();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token_bg}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(raw.as_bytes()).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            let reply_body = response.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str::<Value>(reply_body).unwrap()["result"].take()
        });
        let mut app = App::default();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let calls = panel.drain_pending_agent_calls();
            if !calls.is_empty() {
                for pending in calls {
                    let _ = app.execute_mcp_agent_tool(pending);
                }
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for bridged MCP agent tool call"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let res = handle.join().unwrap();
        assert!(res["isError"].is_null(), "unexpected MCP error: {res}");
        let _ = panel.update(Event::Toggle);
    }
}
