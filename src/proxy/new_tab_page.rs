//! Private CDP new-tab redirect command helpers from proxy.NewTabPage.
//!
//! Keeps URL classification (`chrome://newtab` etc.), shell pipe wrapper
//! formatting, and CDP navigation frame construction; live pipe/socket process
//! spawning is abstracted via [`NewTabBackend`].

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
};

pub trait NewTabBackend: Send + Sync {
    fn launch_with_start_page(
        &self,
        cmd: &[String],
        log_file: &Path,
        start_page: &str,
    ) -> Result<u32, String>;
}

#[derive(Default)]
pub struct NoopNewTabBackend;

impl NewTabBackend for NoopNewTabBackend {
    fn launch_with_start_page(
        &self,
        _cmd: &[String],
        _log_file: &Path,
        _start_page: &str,
    ) -> Result<u32, String> {
        Err("new-tab CDP channel is not connected in this runtime".to_string())
    }
}

pub fn is_new_tab(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    u == "chrome://newtab/"
        || u == "chrome://newtab"
        || u.starts_with("chrome://new-tab-page")
        || u.starts_with("chrome-search://local-ntp")
}

pub fn wrapped_pipe_command(cmd: &[String]) -> Vec<String> {
    let mut out = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "exec \"$@\" 3<\"$KIBO_PIPE_IN\" 4>\"$KIBO_PIPE_OUT\"".to_string(),
        "sh".to_string(),
    ];
    if let Some((first, rest)) = cmd.split_first() {
        out.push(first.clone());
        out.push("--remote-debugging-pipe".to_string());
        out.extend(rest.iter().cloned());
    }
    out
}

pub fn navigate_command(id: u64, session_id: Option<&str>, url: &str) -> String {
    let mut msg = json!({
        "id": id,
        "method": "Page.navigate",
        "params": { "url": url },
    });
    if let Some(sid) = session_id {
        if let Some(obj) = msg.as_object_mut() {
            obj.insert("sessionId".to_string(), json!(sid));
        }
    }
    msg.to_string()
}

pub fn port_launch_command(cmd: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(cmd.len() + 1);
    if let Some((first, rest)) = cmd.split_first() {
        out.push(first.clone());
        out.push("--remote-debugging-port=0".to_string());
        out.extend(rest.iter().cloned());
    }
    out
}

/// Parses `{ "l": { ... }, "s": { ... } }` browser storage payload into `"local:<k>"` / `"session:<k>"`.
pub fn read_storage(json: &str, out: &mut BTreeMap<String, String>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(json) else {
        return;
    };
    for (bucket, prefix) in [("l", "local:"), ("s", "session:")] {
        let Some(Value::Object(entries)) = root.get(bucket) else {
            continue;
        };
        for (k, v) in entries {
            if let Some(s) = v.as_str() {
                out.insert(format!("{prefix}{k}"), s.to_owned());
            }
        }
    }
}

/// Stateful CDP message handler redirecting blank Chromium new tabs to `start_page`
/// and tracking open page URLs for browser storage reads.
#[derive(Debug, Default)]
pub struct NewTabState {
    next_id: u64,
    pub pages: HashMap<String, String>,
    pub titles: HashMap<String, String>,
    attaching: HashMap<u64, String>,
    sent: HashSet<String>,
    go_to: HashMap<String, String>,
}

impl NewTabState {
    pub fn next_command_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub fn discover_targets_command(&mut self) -> String {
        let id = self.next_command_id();
        json!({
            "id": id,
            "method": "Target.setDiscoverTargets",
            "params": { "discover": true }
        })
        .to_string()
    }

    /// Returns the first open page target matching `site` (exact origin or `<site>/...`).
    pub fn find_page_for_site(&self, site: &str) -> Option<&str> {
        let slash_prefix = format!("{site}/");
        self.pages
            .iter()
            .find(|(_, url)| url.as_str() == site || url.starts_with(&slash_prefix))
            .map(|(id, _)| id.as_str())
    }

    /// Processes an incoming CDP JSON message and returns zero or more outbound CDP frames.
    pub fn handle_message(&mut self, msg: &str, start_page: &str) -> Vec<String> {
        let mut outbound = Vec::new();
        let Ok(m) = serde_json::from_str::<Value>(msg) else {
            return outbound;
        };
        if let Some(method) = m.get("method").and_then(Value::as_str) {
            let params = m.get("params");
            if method == "Target.targetDestroyed" {
                if let Some(gone) = params
                    .and_then(|p| p.get("targetId"))
                    .and_then(Value::as_str)
                {
                    self.pages.remove(gone);
                    self.titles.remove(gone);
                    self.sent.remove(gone);
                }
                return outbound;
            }
            if method != "Target.targetCreated" && method != "Target.targetInfoChanged" {
                return outbound;
            }
            let Some(info) = params.and_then(|p| p.get("targetInfo")) else {
                return outbound;
            };
            let target_type = info.get("type").and_then(Value::as_str);
            let url = info.get("url").and_then(Value::as_str);
            let id = info.get("targetId").and_then(Value::as_str);
            let (Some(id), Some("page")) = (id, target_type) else {
                return outbound;
            };
            if let Some(u) = url {
                self.pages.insert(id.to_owned(), u.to_owned());
            }
            let title = info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            self.titles.insert(id.to_owned(), title);

            if !url.is_some_and(is_new_tab) {
                self.sent.remove(id);
                return outbound;
            }
            if !self.sent.insert(id.to_owned()) {
                return outbound;
            }
            let req_id = self.next_command_id();
            self.attaching.insert(req_id, id.to_owned());
            outbound.push(
                json!({
                    "id": req_id,
                    "method": "Target.attachToTarget",
                    "params": { "targetId": id, "flatten": true }
                })
                .to_string(),
            );
            return outbound;
        }

        if let Some(idv) = m.get("id").and_then(Value::as_u64)
            && let Some(target_id) = self.attaching.remove(&idv)
            && let Some(session_id) = m
                .get("result")
                .and_then(|r| r.get("sessionId"))
                .and_then(Value::as_str)
        {
            let dest = self
                .go_to
                .remove(&target_id)
                .unwrap_or_else(|| start_page.to_owned());
            let nav_id = self.next_command_id();
            outbound.push(navigate_command(nav_id, Some(session_id), &dest));
            let detach_id = self.next_command_id();
            outbound.push(
                json!({
                    "id": detach_id,
                    "method": "Target.detachFromTarget",
                    "params": { "sessionId": session_id }
                })
                .to_string(),
            );
        }
        outbound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_tab_detection_wrapped_pipe_storage_and_navigation_parity() {
        assert!(is_new_tab("chrome://newtab/"));
        assert!(is_new_tab("chrome://new-tab-page/"));
        assert!(!is_new_tab("http://opensuite/"));
        assert!(!is_new_tab("https://example.com/chrome://newtab/"));

        let w = wrapped_pipe_command(&[
            "/opt/browser".to_string(),
            "--flag".to_string(),
            "http://opensuite/".to_string(),
        ]);
        assert_eq!(w[0], "/bin/sh");
        assert_eq!(w[4], "/opt/browser");
        assert_eq!(w[5], "--remote-debugging-pipe");
        assert_eq!(w.last().unwrap(), "http://opensuite/");
        assert!(!w.iter().any(|a| a.contains("remote-debugging-port")));

        let mut storage = BTreeMap::new();
        read_storage(r#"{"l":{"token":"abc"},"s":{"bid":"7"}}"#, &mut storage);
        assert_eq!(storage.get("local:token").map(String::as_str), Some("abc"));
        assert_eq!(storage.get("session:bid").map(String::as_str), Some("7"));

        let mut state = NewTabState::default();
        let attach = state.handle_message(
            r#"{"method":"Target.targetCreated","params":{"targetInfo":{"targetId":"tab1","type":"page","url":"chrome://newtab/"}}}"#,
            "http://opensuite/",
        );
        assert_eq!(attach.len(), 1);
        let attach_val: Value = serde_json::from_str(&attach[0]).unwrap();
        let req_id = attach_val["id"].as_u64().unwrap();
        assert_eq!(attach_val["method"], "Target.attachToTarget");

        let nav = state.handle_message(
            &format!(r#"{{"id":{req_id},"result":{{"sessionId":"sess-1"}}}}"#),
            "http://opensuite/",
        );
        assert_eq!(nav.len(), 2);
        let nav_val: Value = serde_json::from_str(&nav[0]).unwrap();
        assert_eq!(nav_val["method"], "Page.navigate");
        assert_eq!(nav_val["params"]["url"], "http://opensuite/");
    }
}
