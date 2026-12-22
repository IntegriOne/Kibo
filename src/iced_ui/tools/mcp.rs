use super::*;
#[path = "mcp_bridge.rs"]
pub mod bridge;
use iced::widget::{checkbox, column};
use kibo::{
    core::{scope::Scope, suite_context::SuiteContext, upstream_proxy::UpstreamProxy},
    mcp::mcp_server::{
        McpAccessPolicy, McpBridge, McpServer, TEXT_TOOLS, TOOLS, is_valid_auto_approve_target,
    },
    organizer::organizer_item::OrganizerItem,
};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub enum Event {
    Port(String),
    Step(i32),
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
}

pub struct Panel {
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
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            port: "9877".into(),
            server: None,
            bridge: None,
            context: None,
            stopping: false,
            error: None,
            last: Arc::new(Mutex::new("none".into())),
            full_access: false,
            allow_http: false,
            policy: McpAccessPolicy::desktop_default(),
            auto_approve_input: String::new(),
            cached_scope: Scope::default(),
            cached_proxies: Vec::new(),
            cached_organizer: Vec::new(),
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
    pub fn subscription(&self, visible: bool) -> Subscription<M> {
        if visible && self.server.is_some() {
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
                self.server = Some(server);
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
            Event::Step(delta) if idle => {
                let port = self.port.parse::<i32>().unwrap_or(9877);
                self.port = (port + delta).clamp(1024, 65535).to_string();
                self.error = None;
            }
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
                        async move { tokio::task::spawn_blocking(move || server.close()).await },
                        |_| M::Mcp(Event::Stopped),
                    );
                }
                match self.port.parse::<u16>() {
                    Ok(port @ 1024..) => self.start(port),
                    _ => self.error = Some("Enter a port from 1024 to 65535.".into()),
                }
            }
            Event::Stopped => self.stopping = false,
            Event::CopyToken => {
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
        let step = |symbol, delta| {
            control(
                container(label(symbol).size(10)).center_x(20).center_y(13),
                M::Ignore,
                HEAD,
            )
            .on_press_maybe(idle.then_some(M::Mcp(Event::Step(delta))))
            .padding(0)
        };
        let copy = |name, message| {
            let color = if running {
                INK
            } else {
                iced::Color::from_rgb8(107, 107, 107)
            };
            control(label(name).tone(color), M::Ignore, HEAD)
                .on_press_maybe(running.then_some(message))
        };
        let controls = row![
            label("Port"),
            row![
                field("", &self.port, |s| M::Mcp(Event::Port(s)))
                    .on_input_maybe(idle.then_some(|s| M::Mcp(Event::Port(s))))
                    .on_submit_maybe(idle.then_some(M::Mcp(Event::Toggle)))
                    .width(68),
                column![step("▴", 1), step("▾", -1)]
            ]
            .align_y(Center),
            btn(if running { "Stop" } else { "Start" }, M::Ignore)
                .on_press_maybe((!self.stopping).then_some(M::Mcp(Event::Toggle))),
            copy("Copy access token", M::Mcp(Event::CopyToken)),
        ]
        .spacing(6)
        .align_y(Center);
        let endpoint = self
            .server
            .as_ref()
            .map(|s| s.endpoint())
            .unwrap_or_default();
        let last = self.last.lock().map(|s| s.clone()).unwrap_or_default();
        let list = if self.full_access {
            TOOLS
                .iter()
                .map(|t| {
                    format!(
                        "{} — {}",
                        t.name,
                        if t.read_only {
                            "read-only"
                        } else {
                            "changes state"
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            TEXT_TOOLS
                .map(|name| format!("{name} — read-only"))
                .join("\n")
        };
        let catalog = scrollable(mono(list).wrapping(text::Wrapping::None))
            .direction(scrollable::Direction::Both {
                horizontal: Default::default(),
                vertical: Default::default(),
            })
            .width(Fill)
            .height(Fill);
        let mode_row = checkbox(self.full_access)
            .label("Expose full project MCP tools (34 tools; off = text helpers only)")
            .on_toggle_maybe(idle.then_some(|on| M::Mcp(Event::FullAccess(on))))
            .size(14);
        let mut content = column![
            label("Connect local MCP clients to Kibo over Streamable HTTP (/mcp)."),
            controls,
            mode_row,
        ]
        .spacing(8);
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
        }
        content = content
            .push(label(self.error.as_deref().unwrap_or(status)))
            .push(
                row![
                    field("", &endpoint, M::Copy).on_input_maybe(None::<fn(String) -> M>),
                    copy("Copy endpoint", M::Copy(endpoint.clone()))
                ]
                .spacing(6)
                .align_y(Center),
            )
            .push(label(format!("Last tool call: {last}")))
            .push(label(if self.full_access {
                "Tools shared with the MCP client (full mode):"
            } else {
                "Tools shared with the MCP client (read-only):"
            }))
            .push(paper(paper(catalog, WHITE).padding(8), LINE).padding(1));
        container(content).padding(16).width(Fill).height(Fill).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::futures::StreamExt;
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
            assert!(!app.dirty);
        }
        let _ = app.update(M::Mcp(Event::Port("65535".into())));
        let _ = app.update(M::Mcp(Event::Step(1)));
        assert_eq!(app.tools.mcp.port, "65535");
    }

    #[tokio::test]
    async fn local_text_panel_requires_a_token_and_only_serves_the_listed_tools() {
        let mut panel = Panel::default();
        panel.start(0);
        let server = panel.server.as_ref().unwrap();
        let port = server.port();
        assert_eq!(server.endpoint(), format!("http://127.0.0.1:{port}/mcp"));
        let request = |token: &str, method: &str, params: Value| {
            let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(raw.as_bytes()).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            response
        };
        assert!(request("bad", "tools/list", json!({})).starts_with("HTTP/1.1 401"));
        let rpc = |method, params| {
            let reply = request(server.token(), method, params);
            let body = reply.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str::<Value>(body).unwrap()["result"].take()
        };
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
    async fn full_mode_exposes_all_34_tools_and_enforces_live_toggles() {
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
        // Least privilege default: HTTP history denied until toggled on.
        assert_eq!(
            call("tools/call", json!({"name":"get_http_traffics","arguments":{}}))["isError"],
            true
        );
        let _ = panel.update(Event::AllowHttpHistory(true));
        assert!(
            call("tools/call", json!({"name":"get_http_traffics","arguments":{}}))["isError"]
                .is_null()
        );
        let _ = panel.update(Event::Toggle);
    }
}
