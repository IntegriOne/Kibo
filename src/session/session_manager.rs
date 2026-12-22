//! Local session state, change listeners and activity history from SessionManager.
use super::{
    cookie::{Cookie, now_ms},
    cookie_jar::CookieJar,
    r#macro::{Item, Macro},
    session_rule::{SessionRule, Trigger},
};
use crate::core::{http_message::HttpMessage, http_service::HttpService};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt,
    sync::{Arc, Weak},
};

pub const JAR_TOOLS: [&str; 5] = ["proxy", "scanner", "repeater", "intruder", "sequencer"];
pub const TRACE_CAP: usize = 1000;

pub fn jar_key(tool: &str) -> String {
    format!("sessions.jar.{tool}")
}

/// Pass None for an absent settings context. A missing setting in an existing
/// context has the legacy per-tool default.
pub fn learns_from(tool: Option<&str>, get: Option<&dyn Fn(&str) -> Option<String>>) -> bool {
    let (Some(tool), Some(get)) = (tool, get) else {
        return true;
    };
    if !JAR_TOOLS.contains(&tool) {
        return true;
    }
    get(&jar_key(tool)).map_or(tool == "proxy", |value| value == "true")
}

pub fn default_rule() -> SessionRule {
    let mut rule = SessionRule::default();
    rule.name = "Use cookies from the cookie jar".into();
    rule.set_tools(["scanner".into()]);
    rule.trigger = Trigger::None;
    rule
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    pub time: i64,
    pub tool: String,
    pub url: String,
    pub rule: String,
    pub action: String,
}

/// Project data only. Activity history and UI listeners belong to the open editor.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub jar: Option<Vec<Cookie>>,
    pub rules: Option<Vec<SessionRule>>,
    pub macros: Option<Vec<Macro>>,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("jar_count", &self.jar.as_ref().map_or(0, Vec::len))
            .field("rules_count", &self.rules.as_ref().map_or(0, Vec::len))
            .field("macros_count", &self.macros.as_ref().map_or(0, Vec::len))
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Project,
    Trace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerId(u64);

type DynListener = dyn Fn() + Send + Sync;

#[derive(Clone)]
enum ListenerEntry {
    Strong(Arc<DynListener>),
    Weak(Weak<DynListener>),
}

impl ListenerEntry {
    fn upgrade(&self) -> Option<Arc<DynListener>> {
        match self {
            Self::Strong(cb) => Some(Arc::clone(cb)),
            Self::Weak(cb) => cb.upgrade(),
        }
    }
}

pub struct SessionManager {
    jar: CookieJar,
    rules: Vec<SessionRule>,
    macros: Vec<Macro>,
    tracing: bool,
    trace: VecDeque<Trace>,
    next_id: u64,
    listeners: BTreeMap<ListenerId, (Change, ListenerEntry)>,
}

impl fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionManager")
            .field("jar_count", &self.jar.all().len())
            .field("rules_count", &self.rules.len())
            .field("macros_count", &self.macros.len())
            .field("tracing", &self.tracing)
            .field("trace_len", &self.trace.len())
            .field("listener_count", &self.listeners.len())
            .finish()
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self {
            jar: CookieJar::default(),
            rules: vec![default_rule()],
            macros: Vec::new(),
            tracing: false,
            trace: VecDeque::new(),
            next_id: 0,
            listeners: BTreeMap::new(),
        }
    }
}

fn find_duplicates<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut order: Vec<&str> = Vec::new();
    for name in names {
        if let Some(count) = counts.get_mut(name) {
            *count += 1;
        } else {
            counts.insert(name, 1);
            order.push(name);
        }
    }
    order
        .into_iter()
        .filter(|name| counts.get(name).is_some_and(|&n| n > 1))
        .map(str::to_owned)
        .collect()
}

impl SessionManager {
    pub fn jar(&self) -> &CookieJar {
        &self.jar
    }
    pub fn rules(&self) -> &[SessionRule] {
        &self.rules
    }
    pub fn macros(&self) -> &[Macro] {
        &self.macros
    }
    pub fn macro_named(&self, name: &str) -> Option<&Macro> {
        self.macros.iter().find(|item| item.name == name)
    }
    pub fn macros_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Macro> {
        self.macros.iter().filter(move |item| item.name == name)
    }
    pub fn duplicate_macro_names(&self) -> Vec<String> {
        find_duplicates(self.macros.iter().map(|m| m.name.as_str()))
    }
    pub fn duplicate_rule_names(&self) -> Vec<String> {
        find_duplicates(self.rules.iter().map(|r| r.name.as_str()))
    }
    pub fn unique_macro_name(&self, base: &str) -> String {
        let base = if base.trim().is_empty() {
            "macro"
        } else {
            base.trim()
        };
        let existing: HashSet<&str> = self.macros.iter().map(|m| m.name.as_str()).collect();
        if !existing.contains(base) {
            return base.to_owned();
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base} ({suffix})");
            if !existing.contains(candidate.as_str()) {
                return candidate;
            }
            suffix += 1;
        }
    }

    pub fn edit_rules(&mut self, edit: impl FnOnce(&mut Vec<SessionRule>)) {
        edit(&mut self.rules);
        self.notify(Change::Project);
    }
    pub fn edit_macros(&mut self, edit: impl FnOnce(&mut Vec<Macro>)) {
        edit(&mut self.macros);
        self.notify(Change::Project);
    }

    /// Add a descriptive row to the last open macro without storing a replayable request.
    pub fn record_summary(&mut self, service: &HttpService, message: &HttpMessage) -> &str {
        if self.macros.is_empty() {
            self.macros.push(Macro::new("login"));
        }
        if let Some(last) = self.macros.last_mut() {
            last.items.push(Item::from_message(service, message));
        }
        self.notify(Change::Project);
        self.macros.last().map_or("", |m| m.name.as_str())
    }

    fn allocate_listener_id(&mut self) -> ListenerId {
        loop {
            let id = ListenerId(self.next_id);
            self.next_id = self.next_id.wrapping_add(1);
            if !self.listeners.contains_key(&id) {
                return id;
            }
        }
    }

    pub fn add_listener(
        &mut self,
        event: Change,
        listener: impl Fn() + Send + Sync + 'static,
    ) -> ListenerId {
        let id = self.allocate_listener_id();
        self.listeners
            .insert(id, (event, ListenerEntry::Strong(Arc::new(listener))));
        id
    }

    pub fn add_weak_listener(&mut self, event: Change, listener: &Arc<DynListener>) -> ListenerId {
        let id = self.allocate_listener_id();
        self.listeners
            .insert(id, (event, ListenerEntry::Weak(Arc::downgrade(listener))));
        id
    }

    pub fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.listeners.remove(&id).is_some()
    }

    pub fn prune_listeners(&mut self) -> usize {
        let before = self.listeners.len();
        self.listeners
            .retain(|_, (_, entry)| entry.upgrade().is_some());
        before.saturating_sub(self.listeners.len())
    }

    pub fn listener_count(&self) -> usize {
        self.listeners
            .values()
            .filter(|(_, entry)| entry.upgrade().is_some())
            .count()
    }

    fn notify(&mut self, event: Change) {
        let mut stale = Vec::new();
        let mut callbacks = Vec::new();
        for (&id, (kind, entry)) in &self.listeners {
            match entry.upgrade() {
                None => stale.push(id),
                Some(cb) if *kind == event => callbacks.push(cb),
                Some(_) => {}
            }
        }
        for id in stale {
            self.listeners.remove(&id);
        }
        for callback in callbacks {
            callback();
        }
    }

    pub fn tracing(&self) -> bool {
        self.tracing
    }
    pub fn set_tracing(&mut self, enabled: bool) {
        self.tracing = enabled;
    }
    pub fn trace(&self) -> impl ExactSizeIterator<Item = &Trace> + DoubleEndedIterator {
        self.trace.iter()
    }
    pub fn clear_trace(&mut self) {
        self.trace.clear();
        self.notify(Change::Trace);
    }

    pub fn record_activity(
        &mut self,
        tool: Option<&str>,
        item: Option<&Item>,
        rule: Option<&SessionRule>,
        action: impl Into<String>,
    ) {
        if !self.tracing {
            return;
        }
        while self.trace.len() >= TRACE_CAP {
            self.trace.pop_front();
        }
        self.trace.push_back(Trace {
            time: now_ms(),
            tool: tool.unwrap_or_default().to_owned(),
            url: item.map(Item::url).unwrap_or_default(),
            rule: rule.map(|r| r.name.clone()).unwrap_or_default(),
            action: action.into(),
        });
        self.notify(Change::Trace);
    }

    pub fn snapshot(&self) -> State {
        State {
            jar: Some(self.jar.all()),
            rules: Some(self.rules.clone()),
            macros: Some(self.macros.clone()),
        }
    }

    pub fn restore(&mut self, state: Option<State>) {
        let Some(state) = state else { return };
        let jar = CookieJar::default();
        for cookie in state.jar.unwrap_or_default() {
            jar.set(cookie);
        }
        self.jar = jar;
        self.rules = state.rules.unwrap_or_default();
        self.macros = state.macros.unwrap_or_default();
        self.clear_trace();
        self.notify(Change::Project);
    }

    /// Appends a replayable request to the last macro (creating `"login"` if none exists).
    pub fn record_to_macro(&mut self, service: &HttpService, request: &HttpMessage) -> &str {
        if self.macros.is_empty() {
            self.macros.push(Macro::new("login"));
        }
        if let Some(last) = self.macros.last_mut() {
            last.items.push(Item::from_replayable(service, request));
        }
        self.notify(Change::Project);
        self.macros.last().map_or("", |m| m.name.as_str())
    }

    /// Applies matching cookie-jar session rules before sending an outgoing HTTP request.
    pub fn before_send(&mut self, tool: &str, service: &HttpService, request: &mut HttpMessage) {
        if !request.is_request() {
            return;
        }
        let matching = self
            .rules
            .iter()
            .find(|r| r.use_cookie_jar && r.applies_to(Some(tool), Some(service)))
            .cloned();
        let Some(rule) = matching else {
            return;
        };
        let before = request.header("Cookie");
        let merged = self
            .jar
            .header_for(service, Some(request), before.as_deref())
            .unwrap_or_default();
        if !merged.is_empty() {
            request.set_header("Cookie", &merged);
        }
        let action = if merged.is_empty() || before.as_deref() == Some(merged.as_str()) {
            "No cookies in the jar for this request".to_owned()
        } else {
            format!("Set the Cookie header from the jar: {merged}")
        };
        let item = Item::from_message(service, request);
        self.record_activity(Some(tool), Some(&item), Some(&rule), action);
    }

    /// Updates the cookie jar from `response` and executes any triggered session macro.
    /// Returns `true` when a macro ran and the caller should retry the request once.
    pub fn after_response(
        &mut self,
        tool: &str,
        service: &HttpService,
        request: &HttpMessage,
        response: &HttpMessage,
        settings_get: Option<&dyn Fn(&str) -> Option<String>>,
    ) -> bool {
        if learns_from(Some(tool), settings_get) {
            self.jar.update_from(service, response);
            if self.tracing && response.header("Set-Cookie").is_some() {
                let item = Item::from_message(service, request);
                self.record_activity(
                    Some(tool),
                    Some(&item),
                    None,
                    "Updated the cookie jar from the response",
                );
            }
        }
        let triggered = self
            .rules
            .iter()
            .find(|r| r.applies_to(Some(tool), Some(service)) && r.triggered(Some(response)))
            .cloned();
        if let Some(rule) = triggered {
            if let Some(m) = self
                .macros
                .iter()
                .find(|m| m.name == rule.macro_name)
                .cloned()
            {
                let item = Item::from_message(service, request);
                self.record_activity(
                    Some(tool),
                    Some(&item),
                    Some(&rule),
                    format!(
                        "Session invalid (status {}); ran macro '{}' and resent the request",
                        response.status_code(),
                        m.name
                    ),
                );
                drop(m.run(&self.jar, None));
                return true;
            }
        }
        false
    }
}

/// Thread-safe `SessionHook` adapter wiring `SessionManager` into `core::http_client`.
pub struct SharedSessionManager {
    inner: std::sync::Mutex<SessionManager>,
    settings: Option<Arc<crate::core::settings::Settings>>,
}

impl SharedSessionManager {
    pub fn new(
        manager: SessionManager,
        settings: Option<Arc<crate::core::settings::Settings>>,
    ) -> Self {
        Self {
            inner: std::sync::Mutex::new(manager),
            settings,
        }
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, SessionManager> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl crate::core::session_hook::SessionHook for SharedSessionManager {
    fn before_send(&self, tool: &str, service: &HttpService, request: &mut HttpMessage) {
        self.lock().before_send(tool, service, request);
    }

    fn after_response(
        &self,
        tool: &str,
        service: &HttpService,
        request: &HttpMessage,
        response: &HttpMessage,
    ) -> bool {
        let mut guard = self.lock();
        if let Some(ref s) = self.settings {
            let getter = |key: &str| {
                let val = s.get(key, "");
                (!val.is_empty()).then_some(val)
            };
            guard.after_response(tool, service, request, response, Some(&getter))
        } else {
            guard.after_response(tool, service, request, response, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn session_manager_injects_cookies_learns_set_cookie_and_triggers_reauth_macro() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: auth=refreshed; Path=/\r\nContent-Length: 2\r\n\r\nok",
            );
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let mut mgr = SessionManager::default();
        mgr.set_tracing(true);
        mgr.record_to_macro(
            &svc,
            &HttpMessage::new(b"POST /reauth HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
        );
        mgr.edit_rules(|rules| {
            let mut r = SessionRule::default();
            r.name = "reauth on 401".into();
            r.set_tools(["repeater".into()]);
            r.macro_name = "login".into();
            r.trigger = Trigger::Status;
            r.trigger_value = "401".into();
            rules.push(r);
        });

        let mut req =
            HttpMessage::new(b"GET /private HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
        let resp_401 =
            HttpMessage::new(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec());
        assert!(mgr.after_response("repeater", &svc, &req, &resp_401, None));

        mgr.before_send("repeater", &svc, &mut req);
        assert_eq!(req.header("Cookie").as_deref(), Some("auth=refreshed"));
        assert!(mgr.trace().len() >= 2);
        drop(srv.join());
    }

    #[test]
    fn http_client_and_shared_session_manager_retry_automatically_after_macro_reauth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /reauth ") {
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh; Path=/\r\nContent-Length: 2\r\n\r\nok",
                    );
                } else if req.contains("sid=fresh") {
                    let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret");
                } else {
                    let _ =
                        conn.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let mut mgr = SessionManager::default();
        mgr.record_to_macro(
            &svc,
            &HttpMessage::new(b"POST /reauth HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
        );
        mgr.edit_rules(|rules| {
            let mut r = SessionRule::default();
            r.name = "reauth".into();
            r.set_tools(["repeater".into()]);
            r.macro_name = "login".into();
            r.trigger = Trigger::Status;
            r.trigger_value = "401".into();
            rules.push(r);
        });
        let shared = SharedSessionManager::new(mgr, None);
        let req = HttpMessage::new(b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
        let (resp, _, _) = crate::core::http_client::send_http1_with_session(
            "repeater",
            &svc,
            &req,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            Some(&shared),
        )
        .unwrap();
        assert_eq!(resp.status_code(), 200);
        assert_eq!(resp.body(), b"secret");
        drop(srv.join());
    }
}
