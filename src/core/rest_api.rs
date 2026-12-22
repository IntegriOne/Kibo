//! Read-only v0.1 responses for local project snapshots from RestApi.
//! This module neither binds a port nor starts work from a request.
use super::{
    issue::Issue,
    log_entry::LogEntry,
    scan_task::{ScanTask, State, Type},
    settings::Settings,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use url::Url;

pub const RUNNING: &str = "rest.running";
pub const URL: &str = "rest.url";
pub const NO_KEY: &str = "rest.noKey";
pub const KEYS: &str = "rest.keys";
pub const DEFAULT_URL: &str = "http://127.0.0.1:1337";

/// Generate a key independently of the settings view.
pub fn new_key() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
pub fn hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}
pub fn valid_key(rows: &str, key: &str) -> bool {
    let digest = hash(key);
    let mut matches = 0u8;
    for row in rows.lines() {
        let mut cells = row.split('\t');
        let Some(enabled) = cells.next() else {
            continue;
        };
        if enabled.trim().eq_ignore_ascii_case("false") || enabled.trim().is_empty() {
            continue;
        }
        if let Some(saved) = cells.nth(2).map(str::trim).filter(|s| !s.is_empty()) {
            matches |= digest.as_bytes().ct_eq(saved.as_bytes()).unwrap_u8();
        }
    }
    matches != 0 && !key.is_empty()
}

#[derive(Serialize)]
struct IssueRecord<'a> {
    name: &'a str,
    severity: String,
    confidence: String,
    origin: String,
    path: &'a str,
    parameter: &'a str,
    description: &'a str,
    evidence: &'a str,
}
impl<'a> From<&'a Issue> for IssueRecord<'a> {
    fn from(issue: &'a Issue) -> Self {
        let d = issue.details();
        Self {
            name: &d.title,
            severity: d.severity.label().to_lowercase(),
            confidence: d.confidence.label().to_lowercase(),
            origin: d
                .service
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            path: &d.path,
            parameter: d.param.as_deref().unwrap_or_default(),
            description: &d.detail,
            evidence: &d.evidence,
        }
    }
}
#[derive(Serialize)]
struct Definition<'a> {
    name: &'a str,
    issue_type_id: i32,
    description: &'a str,
    remediation: &'a str,
    references: &'a str,
}
fn definitions(issues: &[Issue]) -> Vec<Definition<'_>> {
    let mut seen = HashSet::new();
    issues
        .iter()
        .filter_map(|issue| {
            let d = issue.details();
            seen.insert(d.title.as_str()).then_some(Definition {
                name: &d.title,
                issue_type_id: d.module_id,
                description: &d.background,
                remediation: &d.remediation,
                references: &d.references,
            })
        })
        .collect()
}
fn millis(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH);
    let duration = since.unwrap_or_else(|error| error.duration());
    let ms = duration.as_millis().min(i64::MAX as u128) as i64;
    if time < UNIX_EPOCH { -ms } else { ms }
}
#[derive(Serialize)]
struct HistoryRow<'a> {
    tool: &'a str,
    url: String,
    method: String,
    status: u16,
    length: usize,
    time: i64,
}
fn history<'a>(entries: &'a [LogEntry], query: &str) -> io::Result<Vec<HistoryRow<'a>>> {
    let limit = query
        .split('&')
        .filter_map(|part| part.strip_prefix("limit="))
        .find_map(|value| {
            let n = value.bytes().take(6).take_while(u8::is_ascii_digit).count();
            value[..n].parse::<usize>().ok()
        })
        .unwrap_or(100);
    entries[entries.len().saturating_sub(limit)..]
        .iter()
        .map(|entry| {
            let request = entry.request()?;
            let response = entry.response()?;
            let mut url = entry.meta.service.url();
            let method = if let Some(request) = request {
                url.push_str(&request.request_target());
                request.method()
            } else {
                String::new()
            };
            Ok(HistoryRow {
                tool: &entry.meta.tool,
                url,
                method,
                status: response.as_ref().map_or(0, |r| r.status_code()),
                length: response.as_ref().map_or(0, |r| r.len()),
                time: millis(entry.meta.time),
            })
        })
        .collect()
}

/// Identifiers and boundaries from an existing project archive.
pub struct SavedRun {
    pub id: u32,
    pub urls: Vec<String>,
    pub after_task: u64,
    pub started_at: i64,
}
#[derive(Serialize)]
struct Metrics {
    audit_requests_made: u64,
    audit_queue_items_completed: u64,
    audit_queue_items_waiting: u64,
    issue_events: usize,
}
#[derive(Serialize)]
pub struct Status<'a> {
    task_id: u32,
    scan_status: &'static str,
    scan_metrics: Metrics,
    issue_events: Vec<IssueRecord<'a>>,
}
impl SavedRun {
    pub fn hosts(&self) -> HashSet<String> {
        self.urls
            .iter()
            .filter_map(|u| Url::parse(u).ok())
            .filter_map(|url| url.host_str().map(str::to_ascii_lowercase))
            .collect()
    }

    pub fn status<'a>(&self, tasks: &[ScanTask], issues: &'a [Issue]) -> Status<'a> {
        self.status_bounded(tasks, None, issues)
    }

    pub fn status_bounded<'a>(
        &self,
        tasks: &[ScanTask],
        before_task: Option<u64>,
        issues: &'a [Issue],
    ) -> Status<'a> {
        let hosts = self.hosts();
        let (mut requests, mut total, mut done) = (0u64, 0u64, 0u64);
        let mut any = false;
        let mut running = false;
        let mut paused = false;
        for task in tasks.iter().filter(|t| {
            t.number() > self.after_task
                && before_task.is_none_or(|limit| t.number() <= limit)
                && t.kind != Type::LivePassive
                && !(self.started_at > 0 && t.started_at > 0 && t.started_at < self.started_at)
                && task_scope_matches(&t.scope, &hosts)
        }) {
            any = true;
            running |= task.state == State::Running;
            paused |= task.state == State::Paused;
            requests = requests.saturating_add(task.requests);
            total = total.saturating_add(task.items_total);
            done = done.saturating_add(task.items_done);
        }
        let scan_status = if !any {
            "initializing"
        } else if running {
            "running"
        } else if paused {
            "paused"
        } else {
            "succeeded"
        };
        let issue_events: Vec<_> = issues
            .iter()
            .filter(|i| {
                millis(i.time) >= self.started_at && hosts.contains(&i.host().to_ascii_lowercase())
            })
            .map(IssueRecord::from)
            .collect();
        let scan_metrics = Metrics {
            audit_requests_made: requests,
            audit_queue_items_completed: done,
            audit_queue_items_waiting: total.saturating_sub(done),
            issue_events: issue_events.len(),
        };
        Status {
            task_id: self.id,
            scan_status,
            scan_metrics,
            issue_events,
        }
    }
}

fn task_scope_matches(scope: &str, run_hosts: &HashSet<String>) -> bool {
    let trimmed = scope.trim();
    if trimmed.is_empty() || run_hosts.is_empty() {
        return true;
    }
    let scope_hosts: HashSet<String> = trimmed
        .split([',', ';', '\n', ' '])
        .filter_map(|token| Url::parse(token.trim()).ok())
        .filter_map(|u| u.host_str().map(str::to_ascii_lowercase))
        .collect();
    if scope_hosts.is_empty() {
        return true;
    }
    !scope_hosts.is_disjoint(run_hosts)
}

fn upper_bound_for(run: &SavedRun, all_runs: &[SavedRun]) -> Option<u64> {
    let run_hosts = run.hosts();
    all_runs
        .iter()
        .filter(|other| {
            other.id != run.id
                && other.after_task > run.after_task
                && (other.started_at == 0
                    || run.started_at == 0
                    || other.started_at >= run.started_at)
                && other.hosts() != run_hosts
        })
        .map(|other| other.after_task)
        .min()
}

pub struct Reply {
    status: &'static str,
    pub body: Vec<u8>,
}
impl Reply {
    fn ok(value: impl Serialize) -> Self {
        match serde_json::to_vec(&value) {
            Ok(body) => Self {
                status: "200 OK",
                body,
            },
            Err(_) => Self::error(
                "500 Internal Server Error",
                "Could not serialize project data.",
            ),
        }
    }
    fn error(status: &'static str, message: &str) -> Self {
        Self {
            status,
            body: json!({"error":message}).to_string().into_bytes(),
        }
    }
    pub fn status(&self) -> &'static str {
        self.status
    }
    pub fn into_http(self) -> Vec<u8> {
        let mut data=format!("HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",self.status,self.body.len()).into_bytes();
        data.extend(self.body);
        data
    }
}

pub struct RestApi<'a> {
    pub settings: &'a Settings,
    pub issues: &'a [Issue],
    pub entries: &'a [LogEntry],
    pub tasks: &'a [ScanTask],
    pub runs: &'a [SavedRun],
}
impl RestApi<'_> {
    /// Render an in-memory request against a supplied snapshot. Never echo a key.
    pub fn handle(&self, method: &str, target: &str) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        let open = self.settings.get_bool(NO_KEY, false);
        match parts.peek().copied() {
            Some(key) if key != "v0.1" => {
                if !open && !valid_key(&self.settings.get(KEYS, ""), key) {
                    return Reply::error("401 Unauthorized", "The API key is not valid.");
                }
                parts.next();
            }
            _ if !open => {
                return Reply::error(
                    "401 Unauthorized",
                    "An API key is required for this project.",
                );
            }
            _ => {}
        }
        if parts.next() != Some("v0.1") {
            return Reply::error("404 Not Found", "Unknown path. The API is under /v0.1/.");
        }
        let route: Vec<_> = parts.collect();
        if !method.eq_ignore_ascii_case("GET") {
            return Reply::error("405 Method Not Allowed", "Use GET.");
        }
        match route.as_slice() {
            [] => Reply::ok(json!({"version":"0.1","endpoints":[
                {"method":"GET","path":"/v0.1/knowledge_base/issue_definitions"},
                {"method":"GET","path":"/v0.1/scan/{task_id}"},
                {"method":"GET","path":"/v0.1/issues"},
                {"method":"GET","path":"/v0.1/history"}
            ]})),
            ["knowledge_base", "issue_definitions"] => Reply::ok(definitions(self.issues)),
            ["issues"] => Reply::ok(
                self.issues
                    .iter()
                    .map(IssueRecord::from)
                    .collect::<Vec<_>>(),
            ),
            ["history"] => match history(self.entries, query) {
                Ok(rows) => Reply::ok(rows),
                Err(_) => {
                    Reply::error("500 Internal Server Error", "Could not read saved history.")
                }
            },
            ["scan", id] => match id
                .parse::<u32>()
                .ok()
                .and_then(|id| self.runs.iter().find(|run| run.id == id))
            {
                Some(run) => {
                    let bound = upper_bound_for(run, self.runs);
                    Reply::ok(run.status_bounded(self.tasks, bound, self.issues))
                }
                None => Reply::error("404 Not Found", "No scan matches that task ID."),
            },
            _ => Reply::error(
                "404 Not Found",
                "Unknown path. GET /v0.1/ lists the endpoints.",
            ),
        }
    }
}

/// Loopback HTTP/1.1 server runtime serving `RestApi` requests with clean shutdown.
pub struct RestApiServer {
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RestApiServer {
    /// Starts a loopback REST API listener on `bind_addr` (e.g. `"127.0.0.1:0"`).
    pub fn start<F>(bind_addr: &str, handler: F) -> io::Result<Self>
    where
        F: Fn(&str, &str) -> Reply + Send + Sync + 'static,
    {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Duration;

        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "kibo-rest-api",
            move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let h = Arc::clone(&handler);
                            drop(stream.set_nonblocking(false));
                            drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
                            let mut buf = [0u8; 8192];
                            if let Ok(n) = stream.read(&mut buf) {
                                let head = String::from_utf8_lossy(&buf[..n]);
                                let first = head.lines().next().unwrap_or("");
                                let mut parts = first.split_whitespace();
                                let method = parts.next().unwrap_or("GET");
                                let target = parts.next().unwrap_or("/");
                                let reply = h(method, target);
                                drop(stream.write_all(&reply.into_http()));
                                drop(stream.flush());
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    pub fn stop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
    }
}

impl Drop for RestApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        http_client::send_http1_tcp, http_message::HttpMessage, http_service::HttpService,
        settings::Preferences,
    };
    use std::time::Duration;

    #[test]
    fn rest_api_validates_keys_routes_and_serves_over_loopback() {
        let key = new_key().unwrap();
        let digest = hash(&key);
        let settings = Settings::new(Preferences::default());
        settings.set(NO_KEY, "false").unwrap();
        settings
            .set(KEYS, &format!("true\tcli\tcli\t{digest}"))
            .unwrap();

        let api = RestApi {
            settings: &settings,
            issues: &[],
            entries: &[],
            tasks: &[],
            runs: &[],
        };
        assert_eq!(api.handle("GET", "/v0.1/").status(), "401 Unauthorized");
        assert_eq!(
            api.handle("GET", "/badkey/v0.1/").status(),
            "401 Unauthorized"
        );
        assert_eq!(
            api.handle("GET", &format!("/{key}/v0.1/")).status(),
            "200 OK"
        );
        assert_eq!(
            api.handle("POST", &format!("/{key}/v0.1/issues")).status(),
            "405 Method Not Allowed"
        );

        let srv_key = key.clone();
        let srv_digest = digest.clone();
        let mut server = RestApiServer::start("127.0.0.1:0", move |method, target| {
            let s = Settings::new(Preferences::default());
            s.set(NO_KEY, "false").unwrap();
            s.set(KEYS, &format!("true\tcli\tcli\t{srv_digest}"))
                .unwrap();
            let r = RestApi {
                settings: &s,
                issues: &[],
                entries: &[],
                tasks: &[],
                runs: &[],
            };
            r.handle(method, target)
        })
        .unwrap();

        let svc = HttpService::new("127.0.0.1", server.local_addr().port(), false);
        let req = HttpMessage::new(
            format!("GET /{srv_key}/v0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
        );
        let (resp, _, _) = send_http1_tcp(
            &svc,
            &req,
            Duration::from_secs(2),
            Duration::from_secs(2),
            None,
        )
        .unwrap();
        assert_eq!(resp.status_code(), 200);
        assert!(String::from_utf8_lossy(resp.body()).contains("/v0.1/issues"));
        server.stop();
    }
}
