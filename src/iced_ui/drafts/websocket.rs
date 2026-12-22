//! Live WebSocket Repeater tab runtime & Iced UI (migrated from `WebSocketTab`).

use super::{Event, runtime::RuntimeEvent, strip};
use crate::{App, Message as M, Popup, View, traffic, widgets::*};
use iced::{
    Center, Color, Fill,
    widget::{column, *},
};
use kibo::{
    repeater::{
        web_socket_tab::{FrameState, HistoryColumn, WebSocketTab, type_name, web_socket_uri},
        ws_client::{
            WsClientConfig, WsDirection, WsEvent, WsSession, format_extra_headers,
            parse_extra_headers,
        },
    },
    websocket::{DraftDisplay, DraftFormat},
};
use std::sync::Arc;

/// Live runtime state for one WebSocket Repeater tab (keyed by stable `DraftInfo.number`).
pub(super) struct WsTabRuntime {
    pub tab: WebSocketTab,
    pub session: Option<WsSession>,
    session_key: Arc<()>,
    // Only an explicit selection in this project can bind a tab to a live socket.
    attached_proxy: Option<u64>,
    pub connected: bool,
    pub connecting: bool,
    pub connection_id: Option<u64>,
    pub can_send_to_client: bool,
    pub direction: WsDirection,
    pub opcode: u8,
    pub status: String,
    pub search_input: String,
    pub sort_col: Option<HistoryColumn>,
    pub sort_asc: bool,
}

impl Default for WsTabRuntime {
    fn default() -> Self {
        Self {
            tab: WebSocketTab::new(""),
            session: None,
            session_key: Arc::new(()),
            attached_proxy: None,
            connected: false,
            connecting: false,
            connection_id: None,
            can_send_to_client: false,
            direction: WsDirection::ToServer,
            opcode: 1,
            status: "Disconnected".to_owned(),
            search_input: String::new(),
            sort_col: None,
            sort_asc: true,
        }
    }
}

/// UI events for a WebSocket Repeater tab and its `New WebSocket` / `Select WebSocket` dialogs.
#[derive(Clone, Debug)]
pub enum WsAction {
    ToggleConnect,
    Reconnect,
    Send,
    Direction(WsDirection),
    Opcode(u8),
    ToggleDraftHex,
    DraftFormat(DraftFormat),
    NextReceived(bool),
    Search(String),
    Sort(HistoryColumn),
    SelectRow(usize),
    EditAndResend,
    CopySelected,
    SendSelectedToDecoder,
    SendSelectedToComparer,
    DeleteSelected,
    ClearHistory,
    ViewerHex(bool),
    ViewerPage(usize),
    OpenSelectDialog,
    SelectProxyRow(u64),
    AttachSelectedProxy,
    CloneSelectedProxy,
    HeadersInput(String),
    SubprotocolsInput(String),
    SaveAndConnectSocketTarget,
}

fn ws_msg(action: WsAction) -> M {
    M::DraftAction(Event::Ws(action))
}

impl App {
    pub(super) fn restore_socket_display(&mut self) {
        let Some(info) = self
            .project
            .draft_info
            .get(self.draft)
            .filter(|info| info.websocket)
        else {
            return;
        };
        let display = info.socket_display();
        let id = self.active_tab_id();
        let ws = self.drafts.runtime.ws.entry(id).or_default();
        ws.opcode = if display.opcode == 2 { 2 } else { 1 };
        ws.tab.draft.opcode = i32::from(ws.opcode);
        ws.tab.draft.hex = display.format == DraftFormat::Hex;
    }

    fn change_socket_format(&mut self, format: DraftFormat) {
        let Some(info) = self
            .project
            .draft_info
            .get(self.draft)
            .filter(|info| info.websocket)
        else {
            return;
        };
        let mut display = info.socket_display();
        if format == display.format {
            return;
        }
        let Some(raw) = self.project.drafts.get(self.draft) else {
            return;
        };
        match display.format.convert(raw, format) {
            Ok(next) => {
                display.format = format;
                self.store_revision(
                    next,
                    info.target_origin.clone(),
                    self.editors[0].cursor(),
                    Some(display),
                    Default::default(),
                );
                self.load_draft_view();
            }
            Err(reason) => {
                self.status = reason.into();
            }
        }
    }

    pub(super) fn active_ws_runtime(&self) -> Option<&WsTabRuntime> {
        let id = self.active_tab_id();
        self.drafts.runtime.ws.get(&id)
    }

    pub(super) fn handle_ws_runtime_event(&mut self, tab_id: usize, key: &Arc<()>, event: WsEvent) {
        let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) else {
            return;
        };
        if ws.session.is_none() || !Arc::ptr_eq(&ws.session_key, key) {
            return;
        }
        match event {
            WsEvent::Connected {
                connection_id,
                url,
                can_send_to_client,
            } => {
                ws.connecting = false;
                ws.connected = true;
                ws.connection_id = Some(connection_id);
                ws.can_send_to_client = can_send_to_client;
                if !can_send_to_client {
                    ws.direction = WsDirection::ToServer;
                }
                ws.tab.url = url;
                ws.status = format!(
                    "Connected{}",
                    if can_send_to_client {
                        " (attached to Proxy)"
                    } else {
                        ""
                    }
                );
            }
            WsEvent::Frame(frame) => {
                ws.tab.append_recorded(frame);
            }
            WsEvent::Closed(reason) => {
                ws.connecting = false;
                ws.connected = false;
                ws.session = None;
                ws.can_send_to_client = false;
                ws.direction = WsDirection::ToServer;
                ws.status = reason;
            }
            WsEvent::Error(err) => {
                ws.connecting = false;
                ws.connected = false;
                ws.session = None;
                ws.can_send_to_client = false;
                ws.direction = WsDirection::ToServer;
                ws.status = format!("Error: {err}");
            }
        }
    }

    pub(super) fn seed_ws_runtime_for_tab(
        &mut self,
        index: usize,
        initial_frame: Option<FrameState>,
    ) {
        self.project.ensure_draft_numbers();
        let tab_id = self.tab_id_at(index);
        let url = self
            .project
            .draft_info
            .get(index)
            .and_then(|i| i.socket_url.clone())
            .unwrap_or_default();
        let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
        if ws.tab.url.is_empty() && !url.is_empty() {
            ws.tab.url = url;
        }
        if let Some(frame) = initial_frame {
            ws.opcode = if frame.opcode == 2 { 2 } else { 1 };
            ws.tab.append_recorded(frame);
        }
    }

    fn ws_callback(&mut self, tab_id: usize) -> Arc<dyn Fn(WsEvent) + Send + Sync> {
        let queue = Arc::clone(&self.drafts.runtime.queue);
        let session = Arc::new(());
        self.drafts
            .runtime
            .ws
            .entry(tab_id)
            .or_default()
            .session_key = Arc::clone(&session);
        Arc::new(move |event| {
            if let Ok(mut q) = queue.lock() {
                q.push_back(RuntimeEvent::Ws {
                    tab_id,
                    session: Arc::clone(&session),
                    event,
                });
            }
        })
    }

    pub(super) fn ws_connect_direct(&mut self) {
        self.project.ensure_draft_numbers();
        let tab_id = self.active_tab_id();
        let Some(info) = self.project.draft_info.get(self.draft).cloned() else {
            return;
        };
        let url = info.socket_url.unwrap_or_default();
        if web_socket_uri(&url).is_none() {
            self.status = "Configure a valid ws:// or wss:// URL first.".into();
            return;
        }
        self.ws_disconnect();
        let cb = self.ws_callback(tab_id);
        let config = WsClientConfig {
            url: url.clone(),
            extra_headers: parse_extra_headers(&info.socket_headers),
            subprotocols: info.socket_subprotocols,
        };
        let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
        ws.tab.url = url;
        ws.attached_proxy = None;
        ws.connection_id = None;
        match WsSession::connect_direct(config, cb) {
            Ok(session) => {
                ws.connecting = true;
                ws.connected = false;
                ws.can_send_to_client = false;
                ws.direction = WsDirection::ToServer;
                ws.connection_id = Some(session.connection_id());
                ws.session = Some(session);
                ws.status = "Connecting…".to_owned();
            }
            Err(err) => {
                ws.status = format!("Error: {err}");
            }
        }
    }

    pub(super) fn ws_attach_proxy(&mut self, conn_id: u64) {
        let Some(live) = self
            .settings
            .project_websocket(conn_id)
            .filter(|s| s.connected)
        else {
            self.show_socket_picker("This connection is no longer available. Select a connection.");
            return;
        };
        self.project.ensure_draft_numbers();
        let tab_id = self.active_tab_id();
        self.ws_disconnect();
        let cb = self.ws_callback(tab_id);
        let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
        match WsSession::attach_proxy(conn_id, cb) {
            Ok(session) => {
                ws.connecting = false;
                ws.connected = true;
                ws.can_send_to_client = true;
                ws.attached_proxy = Some(conn_id);
                ws.connection_id = Some(conn_id);
                ws.session = Some(session);
                ws.status = "Connected (attached to Proxy)".to_owned();
                if let Some(info) = self.project.draft_info.get_mut(self.draft) {
                    info.socket_connection_id = Some(conn_id);
                    info.socket_url = Some(live.url.clone());
                    info.socket_headers = format_extra_headers(&live.extra_headers);
                    info.socket_subprotocols = live.subprotocols;
                    ws.tab.url = live.url;
                }
                self.mark_dirty();
                self.popup = None;
            }
            Err(err) => {
                ws.status.clone_from(&err);
                self.show_socket_picker(&err);
            }
        }
    }

    pub(super) fn ws_target_changed(&mut self) {
        self.ws_disconnect();
        let tab_id = self.active_tab_id();
        if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
            ws.connection_id = None;
            ws.attached_proxy = None;
            ws.tab.url.clear();
        }
    }

    pub(super) fn ws_disconnect(&mut self) {
        let tab_id = self.active_tab_id();
        if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
            if let Some(sess) = ws.session.take() {
                sess.disconnect();
            }
            ws.connected = false;
            ws.connecting = false;
            ws.can_send_to_client = false;
            ws.direction = WsDirection::ToServer;
            ws.status = "Disconnected".to_owned();
        }
    }

    pub(super) fn ws_send_current(&mut self) {
        let tab_id = self.active_tab_id();
        let text = self
            .project
            .drafts
            .get(self.draft)
            .cloned()
            .unwrap_or_default();
        let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) else {
            self.status = "Connect the WebSocket before sending.".into();
            return;
        };
        let Some(session) = ws.session.clone() else {
            ws.status = "Not connected. Click Reconnect or toggle ON.".to_owned();
            return;
        };
        ws.tab.set_draft_text(&text);
        let format = self.project.draft_info[self.draft].socket_display().format;
        let payload = match format.bytes(&text) {
            Ok(b) => b,
            Err(err) => {
                ws.status = err.to_owned();
                return;
            }
        };
        let dir = ws.direction;
        let op = ws.opcode;
        if let Err(err) = session.send_frame(dir, op, payload) {
            ws.status = format!("Send failed: {err}");
        }
    }

    pub(crate) fn ws_send_tab(&mut self, idx: usize) -> Result<(usize, &'static str, String), String> {
        let tab_id = self.tab_id_at(idx);
        let text = self.project.drafts.get(idx).cloned().unwrap_or_default();
        let format = self.project.draft_info[idx].socket_display().format;
        let payload = format.bytes(&text).map_err(|e| e.to_owned())?;
        let payload_len = payload.len();
        let ws = self
            .drafts
            .runtime
            .ws
            .get_mut(&tab_id)
            .ok_or("WebSocket tab is not connected yet.")?;
        let session = ws
            .session
            .clone()
            .ok_or("WebSocket is disconnected. Connect/reconnect the tab first.")?;
        ws.tab.set_draft_text(&text);
        let dir = ws.direction;
        let op = ws.opcode;
        session
            .send_frame(dir, op, payload)
            .map_err(|err| format!("Send failed: {err}"))?;
        let opcode_label = if op == 2 { "binary" } else { "text" };
        Ok((payload_len, opcode_label, format!("{dir:?}")))
    }

    pub(super) fn ws_action(&mut self, action: WsAction) -> iced::Task<M> {
        let tab_id = self.active_tab_id();
        match action {
            WsAction::ToggleConnect => {
                let is_on = self
                    .drafts
                    .runtime
                    .ws
                    .get(&tab_id)
                    .is_some_and(|w| w.connected || w.connecting);
                if is_on {
                    self.ws_disconnect();
                } else {
                    self.ws_reconnect();
                }
            }
            WsAction::Reconnect => self.ws_reconnect(),
            WsAction::Send => self.ws_send_current(),
            WsAction::Direction(dir) => {
                let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                if dir == WsDirection::ToServer || ws.can_send_to_client {
                    ws.direction = dir;
                }
            }
            WsAction::Opcode(op) => {
                if let Some(info) = self
                    .project
                    .draft_info
                    .get(self.draft)
                    .filter(|info| info.websocket)
                {
                    let mut display = info.socket_display();
                    display.opcode = if op == 2 { 2 } else { 1 };
                    self.store_revision(
                        self.project.drafts[self.draft].clone(),
                        info.target_origin.clone(),
                        self.editors[0].cursor(),
                        Some(display),
                        Default::default(),
                    );
                    self.restore_socket_display();
                }
            }
            WsAction::DraftFormat(format) => self.change_socket_format(format),
            WsAction::ToggleDraftHex => {
                if let Some(info) = self.project.draft_info.get(self.draft) {
                    self.change_socket_format(
                        if info.socket_display().format == DraftFormat::Hex {
                            DraftFormat::Utf8
                        } else {
                            DraftFormat::Hex
                        },
                    );
                }
            }
            WsAction::NextReceived(on) => {
                let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                ws.tab.next_received = on;
            }
            WsAction::Search(q) => {
                let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                ws.search_input = q.clone();
                ws.tab.set_search(&q);
            }
            WsAction::Sort(col) => {
                let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                let asc = if ws.sort_col == Some(col) {
                    !ws.sort_asc
                } else {
                    true
                };
                ws.sort_col = Some(col);
                ws.sort_asc = asc;
                ws.tab.set_sort(Some(col), asc);
            }
            WsAction::SelectRow(view_idx) => {
                let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                ws.tab.select_visible(view_idx);
            }
            WsAction::EditAndResend => {
                let copied = {
                    let ws = self.drafts.runtime.ws.entry(tab_id).or_default();
                    if ws.tab.copy_selected_to_draft() {
                        ws.opcode = if ws.tab.draft.opcode == 2 { 2 } else { 1 };
                        let display = DraftDisplay {
                            opcode: ws.opcode,
                            format: if ws.tab.draft.hex {
                                DraftFormat::Hex
                            } else {
                                DraftFormat::Utf8
                            },
                        };
                        Some((ws.tab.draft.text.clone(), display))
                    } else {
                        None
                    }
                };
                if let Some((text, display)) = copied
                    && let Some(info) = self.project.draft_info.get(self.draft)
                {
                    self.store_revision(
                        text,
                        info.target_origin.clone(),
                        self.editors[0].cursor(),
                        Some(display),
                        Default::default(),
                    );
                    self.load_draft_view();
                }
            }
            WsAction::CopySelected => {
                if let Some(text) = self
                    .drafts
                    .runtime
                    .ws
                    .get(&tab_id)
                    .and_then(|w| w.tab.viewer_text())
                {
                    return iced::clipboard::write(text);
                }
            }
            WsAction::SendSelectedToDecoder => {
                if let Some(text) = self
                    .drafts
                    .runtime
                    .ws
                    .get(&tab_id)
                    .and_then(|w| w.tab.selected_payload())
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                {
                    self.set_decoder_input(text);
                    self.go(crate::Tab::Decoder, 0);
                    return iced::Task::batch([
                        iced::widget::operation::snap_to(
                            "decoder-chain",
                            iced::widget::operation::RelativeOffset::START,
                        ),
                        iced::widget::operation::focus("decoder-0"),
                    ]);
                }
            }
            WsAction::SendSelectedToComparer => {
                if let Some(bytes) = self
                    .drafts
                    .runtime
                    .ws
                    .get(&tab_id)
                    .and_then(|w| w.tab.selected_payload())
                    .map(|p| p.to_vec())
                {
                    self.go(crate::Tab::Comparer, 0);
                    return self.add_comparison_item(bytes, None);
                }
            }
            WsAction::DeleteSelected => {
                if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
                    ws.tab.delete_selected();
                }
            }
            WsAction::ClearHistory => {
                if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
                    ws.tab.clear();
                }
            }
            WsAction::ViewerHex(hex) => {
                if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
                    ws.tab.set_viewer_hex(hex);
                }
            }
            WsAction::ViewerPage(page) => {
                if let Some(ws) = self.drafts.runtime.ws.get_mut(&tab_id) {
                    ws.tab.set_viewer_page(page);
                }
            }
            WsAction::OpenSelectDialog => self.show_socket_picker(""),
            WsAction::SelectProxyRow(id) => {
                self.drafts.strip.ws_selected_proxy = Some(id);
                self.drafts.strip.error.clear();
            }
            WsAction::AttachSelectedProxy => {
                if let Some(id) = self.drafts.strip.ws_selected_proxy {
                    self.ws_attach_proxy(id);
                } else {
                    self.drafts.strip.error = "Select a WebSocket connection first.".into();
                }
            }
            WsAction::CloneSelectedProxy => {
                if let Some(id) = self.drafts.strip.ws_selected_proxy
                    && let Some(info) = self.settings.project_websocket(id)
                {
                    let state = &mut self.drafts.strip;
                    state.text = info.url;
                    state.ws_headers = format_extra_headers(&info.extra_headers);
                    state.ws_subprotocols = info.subprotocols;
                    state.error.clear();
                    self.popup = Some(Popup::Draft(strip::Dialog::SocketTarget));
                    return iced::widget::operation::focus("repeater-socket-url");
                }
                self.drafts.strip.error = "Select a WebSocket connection to clone.".into();
            }
            WsAction::HeadersInput(v) => {
                self.drafts.strip.ws_headers = v;
            }
            WsAction::SubprotocolsInput(v) => {
                self.drafts.strip.ws_subprotocols = v;
            }
            WsAction::SaveAndConnectSocketTarget => {
                let _ = self.strip_event(strip::Command::SaveSocketTarget);
                if self.popup.is_none() {
                    self.ws_connect_direct();
                }
            }
        }
        iced::Task::none()
    }

    fn show_socket_picker(&mut self, message: &str) {
        self.drafts.strip.ws_selected_proxy = None;
        self.drafts.strip.error = message.to_owned();
        self.popup = Some(Popup::Draft(strip::Dialog::SelectSocket));
    }

    fn ws_reconnect(&mut self) {
        let ws = self.active_ws_runtime();
        if let Some(conn_id) = ws.and_then(|w| w.attached_proxy) {
            self.ws_attach_proxy(conn_id);
        } else if ws.and_then(|w| w.connection_id).is_none()
            && self
                .project
                .draft_info
                .get(self.draft)
                .is_some_and(|i| i.socket_connection_id.is_some())
        {
            self.show_socket_picker(
                "Recorded WebSocket. Select a connection or configure a new one.",
            );
        } else {
            self.ws_connect_direct();
        }
    }

    pub(super) fn socket_editor(&self) -> View<'_> {
        let info = self.project.draft_info.get(self.draft);
        let ws = self.active_ws_runtime();
        let connected = ws.is_some_and(|w| w.connected);
        let connecting = ws.is_some_and(|w| w.connecting);
        let can_client = ws.is_some_and(|w| w.can_send_to_client);
        let direction = ws.map_or(WsDirection::ToServer, |w| w.direction);
        let recorded = info.and_then(|i| i.recorded_frame);
        let display = info.map(|i| i.socket_display());
        let opcode = display.map_or(1, |d| d.opcode);
        let format = display.map_or(DraftFormat::Utf8, |d| d.format);
        let next_received = ws.is_none_or(|w| w.tab.next_received);
        let status = ws.map_or("Disconnected", |w| w.status.as_str());
        let conn_id_label = ws
            .and_then(|w| w.connection_id)
            .map(|id| id.to_string())
            .or_else(|| {
                info?
                    .socket_connection_id
                    .map(|id| format!("{id} (recorded)"))
            })
            .unwrap_or_else(|| "—".to_owned());
        let shown_url = info
            .and_then(|i| i.socket_url.as_deref())
            .filter(|s| !s.is_empty())
            .or_else(|| ws.map(|w| w.tab.url.as_str()).filter(|s| !s.is_empty()))
            .unwrap_or("Not configured");

        // ---- Left top bar: WebSocket ID + URL + ON/OFF toggle + Select / New ----
        let toggle_caption = if connecting {
            "Connecting…"
        } else if connected {
            "Connected (ON)"
        } else {
            "Disconnected (OFF)"
        };
        let left_head = row![
            bold(format!("WebSocket ID: {conn_id_label}")).size(13),
            label(shown_url).size(12).wrapping(text::Wrapping::None),
            space().width(Fill),
            control(
                label(toggle_caption)
                    .size(12)
                    .tone(if connected { WHITE } else { INK }),
                ws_msg(WsAction::ToggleConnect),
                if connected { ACCENT } else { HEAD }
            )
            .padding([4, 9]),
            btn("Select WebSocket", ws_msg(WsAction::OpenSelectDialog)),
            btn(
                "Edit URL",
                strip::send(strip::Command::Show(strip::Dialog::SocketTarget))
            ),
        ]
        .spacing(6)
        .align_y(Center);

        // ---- Left compose toolbar: Send, Direction, Reconnect, Next received, Opcode, Hex ----
        let mut compose_bar = row![
            if connected {
                primary("Send", ws_msg(WsAction::Send))
            } else {
                btn("Send", ws_msg(WsAction::Send))
            },
            control(
                label("To server")
                    .size(12)
                    .tone(if direction == WsDirection::ToServer {
                        WHITE
                    } else {
                        INK
                    }),
                ws_msg(WsAction::Direction(WsDirection::ToServer)),
                if direction == WsDirection::ToServer {
                    ACCENT
                } else {
                    HEAD
                }
            )
            .padding([4, 8]),
        ]
        .spacing(6)
        .align_y(Center);

        if can_client {
            compose_bar = compose_bar.push(
                control(
                    label("To client")
                        .size(12)
                        .tone(if direction == WsDirection::ToClient {
                            WHITE
                        } else {
                            INK
                        }),
                    ws_msg(WsAction::Direction(WsDirection::ToClient)),
                    if direction == WsDirection::ToClient {
                        ACCENT
                    } else {
                        HEAD
                    },
                )
                .padding([4, 8]),
            );
        }
        if !connected && !connecting {
            compose_bar = compose_bar.push(btn("Reconnect", ws_msg(WsAction::Reconnect)));
        }
        compose_bar = compose_bar
            .push(
                control(
                    label(if opcode == 2 { "Binary" } else { "Text" }).size(12),
                    ws_msg(WsAction::Opcode(if opcode == 2 { 1 } else { 2 })),
                    HEAD,
                )
                .padding([4, 8]),
            )
            .push(if recorded.is_some() {
                let formats = [
                    DraftFormat::Utf8,
                    DraftFormat::Hex,
                    DraftFormat::Base64,
                    DraftFormat::Latin1,
                ];
                View::from(
                    pick_list(formats, Some(format), |next| {
                        ws_msg(WsAction::DraftFormat(next))
                    })
                    .text_size(12)
                    .padding([4, 8]),
                )
            } else {
                View::from(
                    control(
                        label(format.to_string()).size(12),
                        ws_msg(WsAction::ToggleDraftHex),
                        HEAD,
                    )
                    .padding([4, 8]),
                )
            })
            .push(
                checkbox(next_received)
                    .size(15)
                    .text_size(12)
                    .label("Select next received")
                    .on_toggle(|on| ws_msg(WsAction::NextReceived(on))),
            );

        let pane = &self.drafts.pane;
        let left_footer = row![
            label(status).size(12).width(Fill),
            link("←", M::DraftAction(Event::Next(false))),
            link("→", M::DraftAction(Event::Next(true))),
            field("Search draft", &pane.query, |s| M::DraftAction(
                Event::Find(s)
            ))
            .id("draft-query")
            .width(140)
            .on_submit(M::DraftAction(Event::Next(true))),
            label(if pane.matches.invalid {
                "Invalid regex".into()
            } else {
                format!(
                    "{}/{}",
                    pane.matches.active.map_or(0, |n| n + 1),
                    pane.matches.ranges.len()
                )
            })
            .size(12),
        ]
        .spacing(6)
        .align_y(Center)
        .padding([4, 8]);

        let source = recorded.map(|frame| {
            use kibo::websocket::{Direction, PayloadEncoding};
            let direction = match frame.direction {
                Direction::Outgoing => "To server",
                Direction::Incoming => "To client",
                Direction::Other => "Direction unknown",
            };
            let encoding = match frame.encoding {
                PayloadEncoding::Utf8 => "UTF-8",
                PayloadEncoding::Latin1 => "Latin-1",
                PayloadEncoding::Base64 => "Base64",
            };
            container(
                label(format!(
                    "Captured frame · {direction} · {} · {encoding}",
                    type_name(i32::from(frame.opcode))
                ))
                .size(12),
            )
            .padding([3, 10])
        });
        let left_panel = column![
            container(left_head).padding([6, 10]),
            hline(),
            source,
            container(compose_bar).padding([6, 10]),
            hline(),
            self.draft_input(),
            hline(),
            left_footer,
        ]
        .width(Fill)
        .height(Fill);

        // ---- Right panel: History table (top) + Selected frame viewer (bottom) ----
        let search_q = ws.map_or("", |w| w.search_input.as_str());
        let total_frames = ws.map_or(0, |w| w.tab.history().len());
        let visible_frames: Vec<&FrameState> = ws
            .map(|w| w.tab.visible_history().collect())
            .unwrap_or_default();
        let held_bytes = ws.map_or(0, |w| w.tab.history_bytes());
        let sort_col = ws.and_then(|w| w.sort_col);
        let sort_asc = ws.is_none_or(|w| w.sort_asc);

        let mut right_head = row![
            bold("History").size(13),
            field("Search history", search_q, |q| ws_msg(WsAction::Search(q))).width(160),
            label(format!(
                "{} / {} · {} bytes",
                visible_frames.len(),
                total_frames,
                held_bytes
            ))
            .size(12),
            space().width(Fill),
            btn("Clear history", ws_msg(WsAction::ClearHistory)),
        ]
        .spacing(6)
        .align_y(Center);
        if self.inspector_closed() {
            right_head = right_head.push(link("Inspector", M::Traffic(traffic::Event::Inspector)));
        }

        let col_btn = |title_str: &'static str, col: HistoryColumn, width: f32| -> View<'static> {
            let arrow = if sort_col != Some(col) {
                ""
            } else if sort_asc {
                " ↑"
            } else {
                " ↓"
            };
            control(
                bold(format!("{title_str}{arrow}")).size(12),
                ws_msg(WsAction::Sort(col)),
                HEAD,
            )
            .padding([4, 6])
            .width(width)
            .into()
        };

        let table_header = paper(
            row![
                col_btn("Message", HistoryColumn::Message, 210.),
                col_btn("Direction", HistoryColumn::Direction, 96.),
                col_btn("Manual", HistoryColumn::Manual, 56.),
                col_btn("Length", HistoryColumn::Length, 64.),
                col_btn("Time", HistoryColumn::Time, 128.),
                col_btn("WS ID", HistoryColumn::ConnectionId, 58.),
            ]
            .spacing(2),
            HEAD,
        )
        .width(Fill);

        let selected_ptr = ws
            .and_then(|w| w.tab.selected_frame())
            .map(std::ptr::from_ref);
        let mut rows_col = column![].spacing(1).width(Fill);
        for (view_idx, frame) in visible_frames.iter().enumerate() {
            let is_sel = selected_ptr.is_some_and(|p| std::ptr::eq(p, *frame));
            let dir = match frame.direction.as_str() {
                "→" => "→ To server",
                "←" => "← To client",
                other => other,
            };
            let when = chrono::DateTime::from_timestamp_millis(frame.time)
                .map(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%H:%M:%S %d %b")
                        .to_string()
                })
                .unwrap_or_default();
            let preview = kibo::repeater::web_socket_tab::preview(&frame.payload);
            let line = row![
                label(preview)
                    .size(12)
                    .wrapping(text::Wrapping::None)
                    .width(210),
                label(dir).size(12).width(96),
                label(if frame.manually_generated { "✓" } else { "" })
                    .size(12)
                    .width(56),
                label(frame.payload.len().to_string()).size(12).width(64),
                label(when).size(12).width(128),
                label(if frame.connection_id > 0 {
                    frame.connection_id.to_string()
                } else {
                    String::new()
                })
                .size(12)
                .width(58),
            ]
            .spacing(2)
            .align_y(Center);
            rows_col = rows_col.push(
                control(
                    line,
                    ws_msg(WsAction::SelectRow(view_idx)),
                    if is_sel { SELECTED } else { CLEAR },
                )
                .padding([3, 6])
                .width(Fill),
            );
        }
        if visible_frames.is_empty() {
            rows_col =
                rows_col.push(container(label("No WebSocket messages yet.").size(12)).padding(12));
        }

        let history_table = scrollable(column![table_header, rows_col].width(630))
            .direction(scrollable::Direction::Both {
                vertical: Default::default(),
                horizontal: Default::default(),
            })
            .height(Fill)
            .width(Fill);

        // ---- Bottom viewer for selected history row ----
        let viewer_panel: View<'_> = if let Some(frame) = ws.and_then(|w| w.tab.selected_frame()) {
            let show_hex = ws.and_then(|w| w.tab.viewer_hex()).unwrap_or(false);
            let (page, pages) = ws.and_then(|w| w.tab.viewer_page()).unwrap_or((0, 1));
            let body_text = ws.and_then(|w| w.tab.viewer_text()).unwrap_or_default();
            let mut bar = row![
                bold(type_name(frame.opcode)).size(12),
                label(format!("{} bytes", frame.payload.len())).size(12),
                btn("Edit and resend", ws_msg(WsAction::EditAndResend)),
                btn("Copy", ws_msg(WsAction::CopySelected)),
                btn("To Decoder", ws_msg(WsAction::SendSelectedToDecoder)),
                btn("To Comparer", ws_msg(WsAction::SendSelectedToComparer)),
                btn("Delete", ws_msg(WsAction::DeleteSelected)),
                space().width(Fill),
                checkbox(show_hex)
                    .size(15)
                    .text_size(12)
                    .label("Hex")
                    .on_toggle(|on| ws_msg(WsAction::ViewerHex(on))),
            ]
            .spacing(6)
            .align_y(Center);
            if pages > 1 {
                bar = bar
                    .push(link(
                        "‹",
                        ws_msg(WsAction::ViewerPage(page.saturating_sub(1))),
                    ))
                    .push(label(format!("{}/{pages}", page + 1)).size(12))
                    .push(link(
                        "›",
                        ws_msg(WsAction::ViewerPage((page + 1).min(pages - 1))),
                    ));
            }
            column![
                container(bar).padding([5, 8]),
                hline(),
                scrollable(container(mono(body_text).size(12)).padding(8))
                    .height(Fill)
                    .width(Fill),
            ]
            .height(Fill)
            .width(Fill)
            .into()
        } else {
            container(label("Select a message from History to inspect its payload.").size(12))
                .padding(14)
                .height(Fill)
                .width(Fill)
                .into()
        };

        let right_panel = column![
            container(right_head).padding([6, 10]),
            hline(),
            container(history_table).height(Fill).width(Fill),
            hline(),
            container(viewer_panel).height(Fill).width(Fill),
        ]
        .width(Fill)
        .height(Fill);

        row![left_panel, vline(), right_panel]
            .width(Fill)
            .height(Fill)
            .into()
    }

    pub(super) fn select_socket_dialog(&self) -> View<'_> {
        let sockets = self.settings.project_websockets();
        let selected_id = self.drafts.strip.ws_selected_proxy;
        let selected_live = selected_id.and_then(|id| sockets.iter().find(|s| s.id == id));

        let header = paper(
            row![
                bold("ID").size(12).width(44),
                bold("Source").size(12).width(64),
                bold("Time").size(12).width(92),
                bold("Status").size(12).width(78),
                bold("URL").size(12).width(Fill),
            ]
            .spacing(6),
            HEAD,
        )
        .padding([5, 8])
        .width(Fill);

        let mut list = column![].spacing(2).width(Fill);
        let is_empty = sockets.is_empty();
        let can_attach = selected_live.is_some_and(|s| s.connected);
        let can_clone = selected_live.is_some();
        for sock in sockets {
            let is_sel = selected_id == Some(sock.id);
            let when = chrono::DateTime::from_timestamp_millis(sock.created_ms)
                .map(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%H:%M:%S")
                        .to_string()
                })
                .unwrap_or_default();
            let row_view = row![
                label(sock.id.to_string()).size(12).width(44),
                label(sock.source).size(12).width(64),
                label(when).size(12).width(92),
                label(if sock.connected {
                    "Connected"
                } else {
                    "Closed"
                })
                .size(12)
                .color(if sock.connected {
                    Color::from_rgb8(46, 148, 72)
                } else {
                    Color::from_rgb8(140, 140, 140)
                })
                .width(78),
                label(sock.url)
                    .size(12)
                    .wrapping(text::Wrapping::None)
                    .width(Fill),
            ]
            .spacing(6)
            .align_y(Center);
            list = list.push(
                control(
                    row_view,
                    ws_msg(WsAction::SelectProxyRow(sock.id)),
                    if is_sel { SELECTED } else { CLEAR },
                )
                .padding([5, 8])
                .width(Fill),
            );
        }
        if is_empty {
            list = list.push(
                container(
                    label("No proxied WebSocket connections seen yet. Click New WebSocket to open a direct connection.")
                        .size(12),
                )
                .padding(14),
            );
        }

        column![
            title("Select WebSocket"),
            label("Attach to a live Proxy WebSocket (supports To server & To client injection), clone a connection's handshake, or open a new direct WebSocket."),
            header,
            scrollable(list).height(210).width(Fill),
            label(&self.drafts.strip.error).tone(ACCENT),
            row![
                btn(
                    "New WebSocket",
                    strip::send(strip::Command::Show(strip::Dialog::SocketTarget))
                ),
                space().width(Fill),
                if can_clone {
                    btn("Clone", ws_msg(WsAction::CloneSelectedProxy))
                } else {
                    btn("Clone", M::Ignore)
                },
                if can_attach {
                    primary("Attach", ws_msg(WsAction::AttachSelectedProxy))
                } else {
                    btn("Attach", M::Ignore)
                },
                btn("Cancel", M::Dismiss),
            ]
            .spacing(8),
        ]
        .width(620)
        .spacing(10)
        .into()
    }
}
